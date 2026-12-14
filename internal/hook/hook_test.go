package hook

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/rserva/intentguard/internal/config"
)

// newTestConfig builds a deterministic config for hook evaluation. It starts
// from the package defaults and then pins the fields the hook relies on so the
// tests do not depend on the shipped default values drifting.
func newTestConfig(t *testing.T, mode string) *config.Config {
	t.Helper()

	cfg := config.Default()
	if cfg == nil {
		t.Fatal("config.Default() returned nil")
	}

	cfg.Lockfile = "intent.lock.json"
	cfg.IntentsDir = "intents"
	cfg.ProtectedPaths = []string{
		"intents/**",
		"policies/**",
		"intent.lock.json",
		".agents/hooks.json",
	}
	cfg.Hook.Mode = mode

	return cfg
}

// absRepoPath converts a repo-relative slash path into an absolute path rooted
// at repoRoot, using forward slashes so glob matching is platform independent.
func absRepoPath(repoRoot, rel string) string {
	return filepath.ToSlash(filepath.Join(repoRoot, filepath.FromSlash(rel)))
}

func TestEvaluatePreToolUse(t *testing.T) {
	repoRoot := t.TempDir()
	cfg := newTestConfig(t, "deny")

	cases := []struct {
		name        string
		input       PreToolUseInput
		want        string
		wantReason  []string
		windowsOnly bool
	}{
		{
			name: "edit_file on protected intent document is denied",
			input: PreToolUseInput{
				ToolCall: ToolCall{
					ID:   "call-1",
					Name: "edit_file",
					Args: map[string]any{"Path": absRepoPath(repoRoot, "intents/invariants/INV-001-double-entry-balance.md")},
				},
				HookEventName: "PreToolUse",
			},
			want:       "deny",
			wantReason: []string{"intentguard propose", "protected IntentGuard file"},
		},
		{
			name: "write_file on protected policy is denied",
			input: PreToolUseInput{
				ToolCall: ToolCall{
					Name: "write_file",
					Args: map[string]any{"Path": absRepoPath(repoRoot, "policies/inv-001-balance.cel")},
				},
			},
			want:       "deny",
			wantReason: []string{"intentguard propose"},
		},
		{
			name: "write_file with lowercase path key is still denied",
			input: PreToolUseInput{
				ToolCall: ToolCall{
					Name: "write_file",
					Args: map[string]any{"path": absRepoPath(repoRoot, "policies/inv-001-balance.cel")},
				},
			},
			want: "deny",
		},
		{
			name: "local_ask output_path on lockfile is denied",
			input: PreToolUseInput{
				ToolCall: ToolCall{
					Name: "local_ask",
					Args: map[string]any{"output_path": absRepoPath(repoRoot, "intent.lock.json")},
				},
			},
			want:       "deny",
			wantReason: []string{"intentguard propose"},
		},
		{
			name: "local_ask edit_path on lockfile is denied",
			input: PreToolUseInput{
				ToolCall: ToolCall{
					Name: "local_ask",
					Args: map[string]any{"edit_path": absRepoPath(repoRoot, "intent.lock.json")},
				},
			},
			want: "deny",
		},
		{
			name: "local_replace on agent hooks config is denied",
			input: PreToolUseInput{
				ToolCall: ToolCall{
					Name: "local_replace",
					Args: map[string]any{"path": absRepoPath(repoRoot, ".agents/hooks.json")},
				},
			},
			want: "deny",
		},
		{
			name: "local_kv_set on agent hooks config is denied",
			input: PreToolUseInput{
				ToolCall: ToolCall{
					Name: "local_kv_set",
					Args: map[string]any{"file_path": absRepoPath(repoRoot, ".agents/hooks.json")},
				},
			},
			want: "deny",
		},
		{
			name: "run_command invoking intentguard approve is denied",
			input: PreToolUseInput{
				ToolCall: ToolCall{
					Name: "run_command",
					Args: map[string]any{"CommandLine": "intentguard approve PROP-1 --approver agent"},
				},
			},
			want:       "deny",
			wantReason: []string{"human-only"},
		},
		{
			name: "run_command invoking intentguard reject is denied",
			input: PreToolUseInput{
				ToolCall: ToolCall{
					Name: "run_command",
					Args: map[string]any{"command": "intentguard reject PROP-2"},
				},
			},
			want:       "deny",
			wantReason: []string{"human-only"},
		},
		{
			name: "run_command invoking intentguard lock is denied",
			input: PreToolUseInput{
				ToolCall: ToolCall{
					Name: "run_command",
					Args: map[string]any{"CommandLine": "intentguard lock"},
				},
			},
			want:       "deny",
			wantReason: []string{"human-only"},
		},
		{
			name: "run_command invoking a path qualified intentguard.exe approve is denied",
			input: PreToolUseInput{
				ToolCall: ToolCall{
					Name: "run_command",
					Args: map[string]any{"CommandLine": `./bin/intentguard.exe approve PROP-3`},
				},
			},
			want: "deny",
		},
		{
			name: "run_command redirecting into a protected intent is denied",
			input: PreToolUseInput{
				ToolCall: ToolCall{
					Name: "run_command",
					Args: map[string]any{"CommandLine": "echo bad > intents/foo.md"},
				},
			},
			want:       "deny",
			wantReason: []string{"protected IntentGuard files"},
		},
		{
			name: "run_command appending into a protected intent is denied",
			input: PreToolUseInput{
				ToolCall: ToolCall{
					Name: "run_command",
					Args: map[string]any{"CommandLine": "echo bad >> intents/invariants/INV-001.md"},
				},
			},
			want: "deny",
		},
		{
			name: "run_command using set-content on a protected policy is denied",
			input: PreToolUseInput{
				ToolCall: ToolCall{
					Name: "run_command",
					Args: map[string]any{"CommandLine": `set-content policies\foo.cel`},
				},
			},
			want: "deny",
		},
		{
			name: "run_command using Set-Content on a protected policy is denied",
			input: PreToolUseInput{
				ToolCall: ToolCall{
					Name: "run_command",
					Args: map[string]any{"CommandLine": `Set-Content policies\foo.cel`},
				},
			},
			want:        "deny",
			windowsOnly: true,
		},
		{
			name: "run_command removing a protected policy is denied",
			input: PreToolUseInput{
				ToolCall: ToolCall{
					Name: "run_command",
					Args: map[string]any{"CommandLine": "rm policies/inv-001-balance.cel"},
				},
			},
			want: "deny",
		},
		{
			name: "edit_file on unprotected application code is allowed",
			input: PreToolUseInput{
				ToolCall: ToolCall{
					Name: "edit_file",
					Args: map[string]any{"Path": absRepoPath(repoRoot, "demo/ledger-service/ledger.go")},
				},
			},
			want: "allow",
		},
		{
			name: "run_command running go test is allowed",
			input: PreToolUseInput{
				ToolCall: ToolCall{
					Name: "run_command",
					Args: map[string]any{"CommandLine": "go test ./..."},
				},
			},
			want: "allow",
		},
		{
			name: "run_command mutating an unprotected path is allowed",
			input: PreToolUseInput{
				ToolCall: ToolCall{
					Name: "run_command",
					Args: map[string]any{"CommandLine": "echo hi > demo/notes.txt"},
				},
			},
			want: "allow",
		},
		{
			name: "run_command with a non-mutating intentguard subcommand is allowed",
			input: PreToolUseInput{
				ToolCall: ToolCall{
					Name: "run_command",
					Args: map[string]any{"CommandLine": "intentguard verify --skip-agent"},
				},
			},
			want: "allow",
		},
		{
			name: "unknown tool is allowed",
			input: PreToolUseInput{
				ToolCall: ToolCall{Name: "read_file", Args: map[string]any{"Path": absRepoPath(repoRoot, "intent.lock.json")}},
			},
			want: "allow",
		},
		{
			name: "missing path argument is allowed",
			input: PreToolUseInput{
				ToolCall: ToolCall{Name: "edit_file", Args: map[string]any{"Other": "value"}},
			},
			want: "allow",
		},
		{
			name: "nil args is allowed",
			input: PreToolUseInput{
				ToolCall: ToolCall{Name: "local_replace"},
			},
			want: "allow",
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			if tc.windowsOnly && runtime.GOOS != "windows" {
				t.Skip("case only matches on windows")
			}

			got := EvaluatePreToolUse(repoRoot, cfg, tc.input)
			if got.Decision != tc.want {
				t.Fatalf("decision = %q, want %q (reason: %q)", got.Decision, tc.want, got.Reason)
			}
			for _, want := range tc.wantReason {
				if !strings.Contains(got.Reason, want) {
					t.Errorf("reason %q does not contain %q", got.Reason, want)
				}
			}
			if tc.want == "allow" && got.Reason != "" {
				t.Errorf("allow decision should not carry a reason, got %q", got.Reason)
			}
		})
	}
}

func TestEvaluatePreToolUseForceAskMode(t *testing.T) {
	repoRoot := t.TempDir()
	cfg := newTestConfig(t, "force_ask")

	protected := EvaluatePreToolUse(repoRoot, cfg, PreToolUseInput{
		ToolCall: ToolCall{
			Name: "edit_file",
			Args: map[string]any{"Path": absRepoPath(repoRoot, "intents/invariants/INV-001-double-entry-balance.md")},
		},
	})
	if protected.Decision != "force_ask" {
		t.Fatalf("protected edit decision = %q, want %q (reason: %q)", protected.Decision, "force_ask", protected.Reason)
	}
	if !strings.Contains(protected.Reason, "intentguard propose") {
		t.Errorf("protected edit reason %q does not mention `intentguard propose`", protected.Reason)
	}

	humanOnly := EvaluatePreToolUse(repoRoot, cfg, PreToolUseInput{
		ToolCall: ToolCall{
			Name: "run_command",
			Args: map[string]any{"CommandLine": "intentguard approve PROP-1 --approver agent"},
		},
	})
	if humanOnly.Decision != "deny" {
		t.Fatalf("human-only command decision = %q, want %q even in force_ask mode", humanOnly.Decision, "deny")
	}

	mutating := EvaluatePreToolUse(repoRoot, cfg, PreToolUseInput{
		ToolCall: ToolCall{
			Name: "run_command",
			Args: map[string]any{"CommandLine": "echo bad > policies/foo.cel"},
		},
	})
	if mutating.Decision != "force_ask" {
		t.Fatalf("mutating protected command decision = %q, want %q", mutating.Decision, "force_ask")
	}

	allowed := EvaluatePreToolUse(repoRoot, cfg, PreToolUseInput{
		ToolCall: ToolCall{
			Name: "edit_file",
			Args: map[string]any{"Path": absRepoPath(repoRoot, "demo/ledger-service/ledger.go")},
		},
	})
	if allowed.Decision != "allow" {
		t.Fatalf("unprotected edit decision = %q, want %q", allowed.Decision, "allow")
	}
}

func TestEvaluatePreToolUseNilConfig(t *testing.T) {
	repoRoot := t.TempDir()

	got := EvaluatePreToolUse(repoRoot, nil, PreToolUseInput{
		ToolCall: ToolCall{
			Name: "run_command",
			Args: map[string]any{"CommandLine": "go test ./..."},
		},
	})
	if got.Decision != "allow" {
		t.Fatalf("decision = %q, want %q with nil config", got.Decision, "allow")
	}

	got = EvaluatePreToolUse(repoRoot, nil, PreToolUseInput{
		ToolCall: ToolCall{Name: "some_unknown_tool", Args: map[string]any{"Path": "anything"}},
	})
	if got.Decision != "allow" {
		t.Fatalf("unknown tool decision = %q, want %q with nil config", got.Decision, "allow")
	}
}

func TestEvaluatePreToolUseToolNameIsCaseInsensitive(t *testing.T) {
	repoRoot := t.TempDir()
	cfg := newTestConfig(t, "deny")

	got := EvaluatePreToolUse(repoRoot, cfg, PreToolUseInput{
		ToolCall: ToolCall{
			Name: "  Edit_File  ",
			Args: map[string]any{"Path": absRepoPath(repoRoot, "policies/inv-001-balance.cel")},
		},
	})
	if got.Decision != "deny" {
		t.Fatalf("decision = %q, want %q for mixed-case tool name", got.Decision, "deny")
	}
}

func TestInstallGitHooks(t *testing.T) {
	repoRoot := t.TempDir()
	gitDir := filepath.Join(repoRoot, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatalf("creating .git: %v", err)
	}

	hookPath, err := InstallGitHooks(repoRoot)
	if err != nil {
		t.Fatalf("InstallGitHooks returned error: %v", err)
	}

	if filepath.Base(hookPath) != "pre-commit" {
		t.Errorf("hook path base = %q, want %q", filepath.Base(hookPath), "pre-commit")
	}
	if filepath.Dir(filepath.Dir(hookPath)) != gitDir {
		t.Errorf("hook path %q is not inside %q", hookPath, gitDir)
	}

	data, err := os.ReadFile(hookPath)
	if err != nil {
		t.Fatalf("reading hook file: %v", err)
	}
	content := string(data)

	for _, want := range []string{"#!/bin/sh", "check-lock", "verify --skip-agent", "intentguard"} {
		if !strings.Contains(content, want) {
			t.Errorf("hook script does not contain %q:\n%s", want, content)
		}
	}
	if !strings.Contains(content, "set -e") {
		t.Errorf("hook script does not contain `set -e`:\n%s", content)
	}
}

func TestInstallGitHooksCreatesHooksDirectory(t *testing.T) {
	repoRoot := t.TempDir()
	gitDir := filepath.Join(repoRoot, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatalf("creating .git: %v", err)
	}
	hooksDir := filepath.Join(gitDir, "hooks")
	if _, err := os.Stat(hooksDir); !os.IsNotExist(err) {
		t.Fatalf("expected hooks dir to be absent before install, stat err = %v", err)
	}

	if _, err := InstallGitHooks(repoRoot); err != nil {
		t.Fatalf("InstallGitHooks returned error: %v", err)
	}

	info, err := os.Stat(hooksDir)
	if err != nil {
		t.Fatalf("hooks directory was not created: %v", err)
	}
	if !info.IsDir() {
		t.Fatalf("hooks path %q is not a directory", hooksDir)
	}
}

func TestInstallGitHooksNotARepository(t *testing.T) {
	repoRoot := t.TempDir()

	_, err := InstallGitHooks(repoRoot)
	if err == nil {
		t.Fatal("expected error when .git is missing")
	}
	if !strings.Contains(err.Error(), "not a git repository") {
		t.Errorf("error %q does not mention missing repository", err)
	}
}

func TestInstallGitHooksGitIsAFile(t *testing.T) {
	repoRoot := t.TempDir()
	gitPath := filepath.Join(repoRoot, ".git")
	if err := os.WriteFile(gitPath, []byte("gitdir: elsewhere"), 0o644); err != nil {
		t.Fatalf("writing .git file: %v", err)
	}

	_, err := InstallGitHooks(repoRoot)
	if err == nil {
		t.Fatal("expected error when .git is not a directory")
	}
	if !strings.Contains(err.Error(), "not a directory") {
		t.Errorf("error %q does not mention non-directory .git", err)
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

func TestHandlePreToolUseInvalidJSON(t *testing.T) {
	var stdout bytes.Buffer

	err := HandlePreToolUse(strings.NewReader("{not json"), &stdout)
	if err == nil {
		t.Fatal("expected error for malformed JSON payload")
	}
	if !strings.Contains(err.Error(), "parsing hook input") {
		t.Errorf("error %q does not mention parsing hook input", err)
	}
	if stdout.Len() != 0 {
		t.Errorf("expected no output on parse failure, got %q", stdout.String())
	}
}

func TestHandlePreToolUseReadError(t *testing.T) {
	var stdout bytes.Buffer

	err := HandlePreToolUse(failingReader{}, &stdout)
	if err == nil {
		t.Fatal("expected error when stdin cannot be read")
	}
	if !strings.Contains(err.Error(), "reading hook input") {
		t.Errorf("error %q does not mention reading hook input", err)
	}
}

func TestLookupArg(t *testing.T) {
	args := map[string]any{
		"Path":     "some/path.go",
		"count":    3,
		"Nested":   map[string]any{"a": "b"},
		"emptyStr": "",
	}

	if got, ok := lookupArg(args, "Path"); !ok || got != "some/path.go" {
		t.Errorf("lookupArg(Path) = %q, %v; want %q, true", got, ok, "some/path.go")
	}
	if got, ok := lookupArg(args, "path"); !ok || got != "some/path.go" {
		t.Errorf("lookupArg(path) = %q, %v; want case-insensitive hit", got, ok)
	}
	if got, ok := lookupArg(args, "PATH"); !ok || got != "some/path.go" {
		t.Errorf("lookupArg(PATH) = %q, %v; want case-insensitive hit", got, ok)
	}
	if got, ok := lookupArg(args, "emptyStr"); !ok || got != "" {
		t.Errorf("lookupArg(emptyStr) = %q, %v; want empty string, true", got, ok)
	}
	if _, ok := lookupArg(args, "count"); ok {
		t.Error("lookupArg(count) should not match a non-string value")
	}
	if _, ok := lookupArg(args, "missing"); ok {
		t.Error("lookupArg(missing) should report false")
	}
	if got, ok := lookupArg(nil, "Path"); ok || got != "" {
		t.Errorf("lookupArg(nil, Path) = %q, %v; want empty, false", got, ok)
	}
}

func TestHasMutatingPattern(t *testing.T) {
	cases := []struct {
		command string
		want    bool
	}{
		{"echo hello", false},
		{"go test ./...", false},
		{"git status", false},
		{"ls -la", false},
		{"echo bad > intents/foo.md", true},
		{"echo bad >> intents/foo.md", true},
		{"rm intents/foo.md", true},
		{"mv a b", true},
		{"cp a b", true},
		{"tee out.txt", true},
		{"sed -i s/a/b/ file.txt", true},
		{"git checkout -- file.txt", true},
		{"git restore file.txt", true},
		{"del file.txt", true},
		{"erase file.txt", true},
		{"set-content file.txt", true},
		{"add-content file.txt", true},
		{"out-file file.txt", true},
		{"remove-item file.txt", true},
		{"move-item a b", true},
		{"copy-item a b", true},
		{"rename-item a b", true},
		{"new-item -ItemType File x", true},
	}

	for _, tc := range cases {
		if got := hasMutatingPattern(tc.command); got != tc.want {
			t.Errorf("hasMutatingPattern(%q) = %v, want %v", tc.command, got, tc.want)
		}
	}

	if runtime.GOOS == "windows" {
		if !hasMutatingPattern("Set-Content policies\\foo.cel") {
			t.Error("hasMutatingPattern should match Set-Content case-insensitively on windows")
		}
		if !hasMutatingPattern("RM intents/foo.md") {
			t.Error("hasMutatingPattern should match RM case-insensitively on windows")
		}
	}
}

func TestProtectedReferences(t *testing.T) {
	cfg := &config.Config{
		Lockfile:      "intent.lock.json",
		IntentsDir:    "intents",
		ProtectedPaths: []string{
			"intents/**",
			"./policies/inv-001-balance.cel",
			"  ",
			"",
		},
	}

	refs := protectedReferences(cfg)
	if len(refs) == 0 {
		t.Fatal("protectedReferences returned no references")
	}

	joined := strings.Join(refs, "|")
	for _, want := range []string{"intents/", `intents\`, "policies/inv-001-balance.cel", "intent.lock.json", "intentguard.yaml"} {
		if !strings.Contains(joined, want) {
			t.Errorf("protected references %v do not contain %q", refs, want)
		}
	}

	for _, ref := range refs {
		if ref == "" {
			t.Errorf("protected references contain an empty entry: %v", refs)
		}
		if strings.HasPrefix(ref, "./") {
			t.Errorf("protected reference %q was not trimmed of ./ prefix", ref)
		}
	}

	seen := map[string]bool{}
	for _, ref := range refs {
		if seen[ref] {
			t.Errorf("protected references contain duplicate %q", ref)
		}
		seen[ref] = true
	}
}

func TestFindReferencedProtected(t *testing.T) {
	refs := []string{"intents/", `intents\`, "policies/inv-001-balance.cel", "intent.lock.json"}

	if got, ok := findReferencedProtected("echo bad > intents/foo.md", refs); !ok || got != "intents/" {
		t.Errorf("findReferencedProtected = %q, %v; want %q, true", got, ok, "intents/")
	}
	if got, ok := findReferencedProtected(`Remove-Item policies\inv-001-balance.cel`, refs); !ok || got != `policies/inv-001-balance.cel` {
		t.Errorf("findReferencedProtected = %q, %v; want policies/inv-001-balance.cel, true", got, ok)
	}
	if got, ok := findReferencedProtected("cat intent.lock.json", refs); !ok || got != "intent.lock.json" {
		t.Errorf("findReferencedProtected = %q, %v; want intent.lock.json, true", got, ok)
	}
	if got, ok := findReferencedProtected("go test ./...", refs); ok || got != "" {
		t.Errorf("findReferencedProtected = %q, %v; want empty, false", got, ok)
	}
	if _, ok := findReferencedProtected("echo bad > demo/notes.txt", refs); ok {
		t.Error("findReferencedProtected should not match unprotected paths")
	}
	if _, ok := findReferencedProtected("echo bad > intents/foo.md", nil); ok {
		t.Error("findReferencedProtected should return false for an empty reference list")
	}
}

func TestFindIntentID(t *testing.T) {
	repoRoot := t.TempDir()
	intentsDir := filepath.Join(repoRoot, "intents", "invariants")
	if err := os.MkdirAll(intentsDir, 0o755); err != nil {
		t.Fatalf("creating intents dir: %v", err)
	}

	doc := "---\nkind: invariant\nid: INV-001\ntitle: Double entry\nscope:\n  - demo/*.go\nchecks:\n  - id: c1\n    engine: cel\n    policy: policies/inv-001-balance.cel\n---\nBody\n"
	if err := os.WriteFile(filepath.Join(intentsDir, "INV-001-double-entry-balance.md"), []byte(doc), 0o644); err != nil {
		t.Fatalf("writing intent doc: %v", err)
	}

	cfg := &config.Config{IntentsDir: "intents"}

	if got := findIntentID(cfg, repoRoot, "intents/invariants/INV-001-double-entry-balance.md"); got != "INV-001" {
		t.Errorf("findIntentID (intent file) = %q, want %q", got, "INV-001")
	}
	if got := findIntentID(cfg, repoRoot, "policies/inv-001-balance.cel"); got != "INV-001" {
		t.Errorf("findIntentID (policy file) = %q, want %q", got, "INV-001")
	}

	got := findIntentID(cfg, repoRoot, "intents/invariants/OTHER.md")
	if got != "<intent-id>" {
		t.Errorf("findIntentID for unmatched scope = %q, want %q", got, "<intent-id>")
	}

	missing := findIntentID(cfg, filepath.Join(repoRoot, "does-not-exist"), "intents/x.md")
	if missing != "<intent-id>" {
		t.Errorf("findIntentID with missing intents dir = %q, want %q", missing, "<intent-id>")
	}
}

func TestFindIntentIDSkipsInvalidDocuments(t *testing.T) {
	repoRoot := t.TempDir()
	intentsDir := filepath.Join(repoRoot, "intents")
	if err := os.MkdirAll(intentsDir, 0o755); err != nil {
		t.Fatalf("creating intents dir: %v", err)
	}

	if err := os.WriteFile(filepath.Join(intentsDir, "no-id.yaml"), []byte("scope:\n  - intents/**\n"), 0o644); err != nil {
		t.Fatalf("writing intent doc: %v", err)
	}
	if err := os.WriteFile(filepath.Join(intentsDir, "broken.yaml"), []byte("id: [unclosed\n"), 0o644); err != nil {
		t.Fatalf("writing broken intent doc: %v", err)
	}
	if err := os.WriteFile(filepath.Join(intentsDir, "notes.txt"), []byte("id: NOPE\n"), 0o644); err != nil {
		t.Fatalf("writing non-yaml file: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(intentsDir, "subdir"), 0o755); err != nil {
		t.Fatalf("creating subdir: %v", err)
	}

	cfg := &config.Config{IntentsDir: "intents"}
	got := findIntentID(cfg, repoRoot, "intents/invariants/INV-001.md")
	if got != "<intent-id>" {
		t.Errorf("findIntentID = %q, want %q when no valid intent matches", got, "<intent-id>")
	}
}

func TestResolveRepoRoot(t *testing.T) {
	repoRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repoRoot, ".git"), 0o755); err != nil {
		t.Fatalf("creating .git: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoRoot, "intentguard.yaml"), []byte(""), 0o644); err != nil {
		t.Fatalf("writing intentguard.yaml: %v", err)
	}

	input := &PreToolUseInput{
		CWD:            repoRoot,
		WorkspacePaths: []string{repoRoot},
	}

	got, err := resolveRepoRoot(input)
	if err != nil {
		t.Skipf("config.FindRepoRoot could not resolve the temp repository: %v", err)
	}
	if got == "" {
		t.Fatal("resolveRepoRoot returned an empty root")
	}
	if !strings.Contains(filepath.ToSlash(got), filepath.Base(filepath.ToSlash(repoRoot))) {
		t.Errorf("resolveRepoRoot = %q, want a path under %q", got, repoRoot)
	}
}

func TestResolveRepoRootPrefersCWD(t *testing.T) {
	cwdRoot := t.TempDir()
	workspaceRoot := t.TempDir()
	for _, root := range []string{cwdRoot, workspaceRoot} {
		if err := os.MkdirAll(filepath.Join(root, ".git"), 0o755); err != nil {
			t.Fatalf("creating .git: %v", err)
		}
		if err := os.WriteFile(filepath.Join(root, "intentguard.yaml"), []byte(""), 0o644); err != nil {
			t.Fatalf("writing intentguard.yaml: %v", err)
		}
	}

	input := &PreToolUseInput{
		CWD:            cwdRoot,
		WorkspacePaths: []string{workspaceRoot},
	}

	got, err := resolveRepoRoot(input)
	if err != nil {
		t.Skipf("config.FindRepoRoot could not resolve the temp repositories: %v", err)
	}
	if filepath.ToSlash(got) != filepath.ToSlash(cwdRoot) {
		t.Errorf("resolveRepoRoot = %q, want CWD %q", got, cwdRoot)
	}
}

func TestResolveRepoRootFallsBackToWorkspace(t *testing.T) {
	workspaceRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(workspaceRoot, ".git"), 0o755); err != nil {
		t.Fatalf("creating .git: %v", err)
	}
	if err := os.WriteFile(filepath.Join(workspaceRoot, "intentguard.yaml"), []byte(""), 0o644); err != nil {
		t.Fatalf("writing intentguard.yaml: %v", err)
	}

	input := &PreToolUseInput{
		CWD:            filepath.Join(workspaceRoot, "definitely", "missing", "dir"),
		WorkspacePaths: []string{workspaceRoot},
	}

	got, err := resolveRepoRoot(input)
	if err != nil {
		t.Skipf("config.FindRepoRoot could not resolve the temp repository: %v", err)
	}
	if filepath.ToSlash(got) != filepath.ToSlash(workspaceRoot) {
		t.Errorf("resolveRepoRoot = %q, want workspace %q", got, workspaceRoot)
	}
}

func TestCheckTargetPathUnprotected(t *testing.T) {
	repoRoot := t.TempDir()
	cfg := newTestConfig(t, "deny")

	out, blocked := checkTargetPath(repoRoot, cfg, absRepoPath(repoRoot, "demo/ledger-service/ledger.go"))
	if blocked {
		t.Fatalf("expected unprotected path to not be blocked, got %+v", out)
	}
	if out.Decision != "" {
		t.Errorf("unprotected path returned decision %q, want empty", out.Decision)
	}
}

func TestCheckCommandUnprotected(t *testing.T) {
	repoRoot := t.TempDir()
	cfg := newTestConfig(t, "deny")

	out, blocked := checkCommand(repoRoot, cfg, "echo hi > demo/notes.txt")
	if blocked {
		t.Fatalf("expected unprotected command to not be blocked, got %+v", out)
	}

	out, blocked = checkCommand(repoRoot, cfg, "go build ./...")
	if blocked {
		t.Fatalf("expected non-mutating command to not be blocked, got %+v", out)
	}
}