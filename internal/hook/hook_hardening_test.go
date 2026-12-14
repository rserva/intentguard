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

// TestEvaluatePreToolUseAllowsCheckLockAndSkipLockAndProposeRationale verifies
// that non-escalating subcommands and flags are allowed while a chained
// human-only approve is still denied.
func TestEvaluatePreToolUseAllowsCheckLockAndSkipLockAndProposeRationale(t *testing.T) {
	cfg := hardeningTestConfig(t)
	cfg.Hook.Mode = "deny"

	allowed := []string{
		"intentguard check-lock",
		"intentguard verify --skip-lock",
		`intentguard propose --intent INV-001 --target intents/INV-001.md --rationale "fix lock and approve wording" --proposed-content "x"`,
	}
	for _, command := range allowed {
		out := EvaluatePreToolUse(t.TempDir(), cfg, runCommandInput(command))
		assertAllowed(t, out, command)
	}

	command := "echo ok && intentguard --repo . approve PROP-1"
	out := EvaluatePreToolUse(t.TempDir(), cfg, runCommandInput(command))
	assertDenied(t, out, command)
}

// TestCheckTargetPathBlocksNewFileUnderSymlinkedDir verifies that a new file
// written through a symlinked directory leading to a protected path is denied.
func TestCheckTargetPathBlocksNewFileUnderSymlinkedDir(t *testing.T) {
	repoRoot := t.TempDir()

	intentsDir := filepath.Join(repoRoot, "intents", "invariants")
	if err := os.MkdirAll(intentsDir, 0o755); err != nil {
		t.Fatalf("creating intents directory: %v", err)
	}

	linkDir := filepath.Join(repoRoot, "linkdir")
	if err := os.Symlink(intentsDir, linkDir); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}

	cfg := hardeningTestConfig(t)
	cfg.Hook.Mode = "deny"
	cfg.IntentsDir = "intents"
	cfg.ProtectedPaths = []string{
		filepath.ToSlash(filepath.Join("intents", "invariants", "*")),
		"intents/**",
	}

	command := filepath.Join("linkdir", "new-invariant.md")
	out := EvaluatePreToolUse(repoRoot, cfg, writeCommandInput(command))

	if out.Decision != "deny" {
		t.Fatalf("expected decision %q for new file under symlinked dir, got %q (reason=%q)", "deny", out.Decision, out.Reason)
	}
}

// TestCheckTargetPathBlocksNewFileUnderSymlinkedRepoAndDir verifies that a new
// file written through a symlinked repo root and a symlinked directory leading
// to a protected path is denied.
func TestCheckTargetPathBlocksNewFileUnderSymlinkedRepoAndDir(t *testing.T) {
	base := t.TempDir()
	realRoot := filepath.Join(base, "real")

	intentsDir := filepath.Join(realRoot, "intents", "invariants")
	if err := os.MkdirAll(intentsDir, 0o755); err != nil {
		t.Fatalf("creating intents directory: %v", err)
	}

	linkDir := filepath.Join(realRoot, "linkdir")
	if err := os.Symlink(intentsDir, linkDir); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}

	aliasRoot := filepath.Join(base, "alias")
	if err := os.Symlink(realRoot, aliasRoot); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}

	cfg := hardeningTestConfig(t)
	cfg.Hook.Mode = "deny"
	cfg.IntentsDir = "intents"
	cfg.ProtectedPaths = []string{
		filepath.ToSlash(filepath.Join("intents", "invariants", "*")),
		"intents/**",
	}

	out := EvaluatePreToolUse(aliasRoot, cfg, writeCommandInput(filepath.Join("linkdir", "new-invariant.md")))

	if out.Decision != "deny" {
		t.Fatalf("expected decision %q for new file under symlinked repo and dir, got %q (reason=%q)", "deny", out.Decision, out.Reason)
	}
}

// TestInstallGitHooksRefusesOverwriteNonIntentGuardHook verifies that
// InstallGitHooks refuses to overwrite an existing non-IntentGuard pre-commit
// hook and preserves its contents.
func TestInstallGitHooksRefusesOverwriteNonIntentGuardHook(t *testing.T) {
	repoRoot := t.TempDir()

	gitDir := filepath.Join(repoRoot, ".git")
	hooksDir := filepath.Join(gitDir, "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		t.Fatalf("creating hooks directory: %v", err)
	}

	hookPath := filepath.Join(hooksDir, "pre-commit")
	original := "#!/bin/sh\necho custom\n"
	if err := os.WriteFile(hookPath, []byte(original), 0o755); err != nil {
		t.Fatalf("writing existing hook: %v", err)
	}

	if _, err := InstallGitHooks(repoRoot); err == nil {
		t.Fatal("expected InstallGitHooks to refuse overwriting a non-IntentGuard hook")
	}

	data, err := os.ReadFile(hookPath)
	if err != nil {
		t.Fatalf("reading hook after refusal: %v", err)
	}
	if string(data) != original {
		t.Fatalf("expected existing hook to be preserved, got %q", string(data))
	}
}

// TestInstallGitHooksSupportsWorktreeGitdirFile verifies that InstallGitHooks
// resolves a .git file pointing at a linked worktree gitdir and writes the
// pre-commit hook into that resolved directory.
func TestInstallGitHooksSupportsWorktreeGitdirFile(t *testing.T) {
	repoRoot := t.TempDir()

	worktreeDir := filepath.Join(repoRoot, ".git-worktree")
	if err := os.MkdirAll(worktreeDir, 0o755); err != nil {
		t.Fatalf("creating worktree gitdir: %v", err)
	}

	gitPath := filepath.Join(repoRoot, ".git")
	if err := os.WriteFile(gitPath, []byte("gitdir: .git-worktree\n"), 0o644); err != nil {
		t.Fatalf("writing .git file: %v", err)
	}

	if _, err := InstallGitHooks(repoRoot); err != nil {
		t.Fatalf("InstallGitHooks returned an error: %v", err)
	}

	hookPath := filepath.Join(worktreeDir, "hooks", "pre-commit")
	if _, err := os.Stat(hookPath); err != nil {
		t.Fatalf("expected pre-commit hook at %s: %v", hookPath, err)
	}
}