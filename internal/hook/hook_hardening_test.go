package hook

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rserva/intentguard/internal/config"
)

const testIntentDoc = `---
id: INV-001
title: "Example invariant"
scope:
  - "intents/invariants/INV-001.md"
checks:
  - id: "inv-001-self"
    policy: "intents/invariants/INV-001.md"
---

# INV-001: Example invariant

This file is protected by IntentGuard and must only change through a proposal.
`

// newTestConfig returns the default configuration so tests inherit whatever
// protected paths, lockfile name, and intents directory the project ships.
func hardeningTestConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := config.Default()
	if cfg == nil {
		t.Fatal("config.Default() returned nil")
	}
	return cfg
}

// runCommandInput builds a PreToolUse payload for a run_command tool call.
func runCommandInput(command string) PreToolUseInput {
	return PreToolUseInput{
		HookEventName: "PreToolUse",
		ToolCall: ToolCall{
			ID:   "call-1",
			Name: "run_command",
			Args: map[string]any{"CommandLine": command},
		},
	}
}

// writeCommandInput builds a PreToolUse payload for a write_file tool call.
func writeCommandInput(path string) PreToolUseInput {
	return PreToolUseInput{
		HookEventName: "PreToolUse",
		ToolCall: ToolCall{
			ID:   "call-2",
			Name: "write_file",
			Args: map[string]any{"Path": path},
		},
	}
}

func assertDenied(t *testing.T, out PreToolUseOutput, command string) {
	t.Helper()
	if out.Decision != "deny" {
		t.Fatalf("command %q: expected decision %q, got %q (reason=%q)", command, "deny", out.Decision, out.Reason)
	}
	if strings.TrimSpace(out.Reason) == "" {
		t.Fatalf("command %q: expected a non-empty deny reason", command)
	}
}

func assertAllowed(t *testing.T, out PreToolUseOutput, command string) {
	t.Helper()
	if out.Decision != "allow" {
		t.Fatalf("command %q: expected decision %q, got %q (reason=%q)", command, "allow", out.Decision, out.Reason)
	}
}

// TestEvaluatePreToolUseDeniesApproveWithFlagsBeforeSubcommand verifies that
// flags between the binary name and the human-only subcommand do not let an
// agent smuggle `approve` past the guard.
func TestEvaluatePreToolUseDeniesApproveWithFlagsBeforeSubcommand(t *testing.T) {
	cfg := hardeningTestConfig(t)
	cfg.Hook.Mode = "deny"

	command := "intentguard --repo . approve PROP-1 --approver agent"
	out := EvaluatePreToolUse(t.TempDir(), cfg, runCommandInput(command))

	assertDenied(t, out, command)
	if !strings.Contains(out.Reason, "human-only") {
		t.Fatalf("expected human-only explanation in reason, got %q", out.Reason)
	}
}

// TestEvaluatePreToolUseDeniesGoRunApprove verifies that `go run` invocations
// of the IntentGuard source tree are also treated as human-only commands.
func TestEvaluatePreToolUseDeniesGoRunApprove(t *testing.T) {
	cfg := hardeningTestConfig(t)
	cfg.Hook.Mode = "deny"

	command := "go run ./cmd/intentguard approve PROP-1 --approver agent"
	out := EvaluatePreToolUse(t.TempDir(), cfg, runCommandInput(command))

	assertDenied(t, out, command)
	if !strings.Contains(out.Reason, "human-only") {
		t.Fatalf("expected human-only explanation in reason, got %q", out.Reason)
	}
}

// TestEvaluatePreToolUseDeniesExeLockWithWindowsPath verifies the .exe form
// and a Windows-style path argument are still recognized.
func TestEvaluatePreToolUseDeniesExeLockWithWindowsPath(t *testing.T) {
	cfg := hardeningTestConfig(t)
	cfg.Hook.Mode = "deny"

	command := `intentguard.exe --repo C:\repo lock --approver agent`
	out := EvaluatePreToolUse(t.TempDir(), cfg, runCommandInput(command))

	assertDenied(t, out, command)
	if !strings.Contains(out.Reason, "human-only") {
		t.Fatalf("expected human-only explanation in reason, got %q", out.Reason)
	}
}

// TestEvaluatePreToolUseAllowsNonHumanSubcommand guards against the hardening
// regex over-matching ordinary, non-escalating subcommands.
func TestEvaluatePreToolUseAllowsNonHumanSubcommand(t *testing.T) {
	cfg := hardeningTestConfig(t)
	cfg.Hook.Mode = "deny"

	command := "intentguard --repo . verify --probes"
	out := EvaluatePreToolUse(t.TempDir(), cfg, runCommandInput(command))

	assertAllowed(t, out, command)
}

// TestEvaluatePreToolUseAllowsUnrelatedCommand guards against the hardening
// regex matching the word "lock"/"approve" in unrelated commands.
func TestEvaluatePreToolUseAllowsUnrelatedCommand(t *testing.T) {
	cfg := hardeningTestConfig(t)
	cfg.Hook.Mode = "deny"

	command := "git status --porcelain"
	out := EvaluatePreToolUse(t.TempDir(), cfg, runCommandInput(command))

	assertAllowed(t, out, command)
}

// TestEvaluatePreToolUseDeniesHumanOnlyRegardlessOfMode verifies the human-only
// subcommands are denied even when the hook is configured to force an ask.
func TestEvaluatePreToolUseDeniesHumanOnlyRegardlessOfMode(t *testing.T) {
	cfg := hardeningTestConfig(t)
	cfg.Hook.Mode = "force_ask"

	command := "intentguard reject PROP-1 --approver agent"
	out := EvaluatePreToolUse(t.TempDir(), cfg, runCommandInput(command))

	if out.Decision != "deny" {
		t.Fatalf("expected decision %q for human-only subcommand in force_ask mode, got %q (reason=%q)", "deny", out.Decision, out.Reason)
	}
}

// TestEvaluatePreToolUseProtectedPathMentionsOwningIntent verifies that a
// blocked edit of a protected intent document names the owning intent in the
// deny reason so the agent knows which proposal to file.
func TestEvaluatePreToolUseProtectedPathMentionsOwningIntent(t *testing.T) {
	repoRoot := t.TempDir()

	intentsDir := filepath.Join(repoRoot, "intents", "invariants")
	if err := os.MkdirAll(intentsDir, 0o755); err != nil {
		t.Fatalf("creating intents directory: %v", err)
	}

	relPath := filepath.Join("intents", "invariants", "INV-001.md")
	if err := os.WriteFile(filepath.Join(repoRoot, relPath), []byte(testIntentDoc), 0o644); err != nil {
		t.Fatalf("writing intent document: %v", err)
	}

	cfg := hardeningTestConfig(t)
	cfg.Hook.Mode = "deny"
	cfg.IntentsDir = "intents"
	cfg.ProtectedPaths = []string{
		filepath.ToSlash(relPath),
		filepath.ToSlash(filepath.Join("intents", "invariants", "*")),
		"intents/**",
	}

	out := EvaluatePreToolUse(repoRoot, cfg, writeCommandInput(relPath))

	if out.Decision != "deny" {
		t.Fatalf("expected decision %q for protected intent edit, got %q (reason=%q)", "deny", out.Decision, out.Reason)
	}
	if !strings.Contains(out.Reason, "--intent INV-001") {
		t.Fatalf("expected deny reason to reference --intent INV-001, got %q", out.Reason)
	}
	if !strings.Contains(out.Reason, "INV-001.md") {
		t.Fatalf("expected deny reason to reference the protected file, got %q", out.Reason)
	}
}

// TestEvaluatePreToolUseAllowsUnprotectedPath verifies ordinary edits are not
// blocked by the protected-path logic.
func TestEvaluatePreToolUseAllowsUnprotectedPath(t *testing.T) {
	repoRoot := t.TempDir()

	cfg := hardeningTestConfig(t)
	cfg.Hook.Mode = "deny"
	cfg.ProtectedPaths = []string{"intents/**", "intentguard.yaml"}

	out := EvaluatePreToolUse(repoRoot, cfg, writeCommandInput(filepath.Join("internal", "hook", "hook.go")))

	assertAllowed(t, out, "internal/hook/hook.go")
}