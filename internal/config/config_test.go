package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

func mustWriteFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatalf("MkdirAll(%s): %v", filepath.Dir(p), err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile(%s): %v", p, err)
	}
	return p
}

func mustMkdir(t *testing.T, dir string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("MkdirAll(%s): %v", dir, err)
	}
	return dir
}

// ---------------------------------------------------------------------------
// Default
// ---------------------------------------------------------------------------

func TestDefault_PopulatesSensibleValues(t *testing.T) {
	cfg := Default()

	if cfg == nil {
		t.Fatal("Default() returned nil")
	}
	if cfg.Version != 1 {
		t.Errorf("Version = %d, want 1", cfg.Version)
	}
	if cfg.IntentsDir != "intents" {
		t.Errorf("IntentsDir = %q, want %q", cfg.IntentsDir, "intents")
	}
	if cfg.Lockfile != "intent.lock.json" {
		t.Errorf("Lockfile = %q, want %q", cfg.Lockfile, "intent.lock.json")
	}
	if cfg.ProposalsDir != ".intentguard/proposals" {
		t.Errorf("ProposalsDir = %q, want %q", cfg.ProposalsDir, ".intentguard/proposals")
	}
	if cfg.AuditLog != ".intentguard/audit.jsonl" {
		t.Errorf("AuditLog = %q, want %q", cfg.AuditLog, ".intentguard/audit.jsonl")
	}
	if cfg.Hook.Mode != "deny" {
		t.Errorf("Hook.Mode = %q, want %q", cfg.Hook.Mode, "deny")
	}
	if cfg.AgentReviewer.Backend != "mock" {
		t.Errorf("AgentReviewer.Backend = %q, want %q", cfg.AgentReviewer.Backend, "mock")
	}
	if cfg.AgentReviewer.TimeoutSeconds != 30 {
		t.Errorf("AgentReviewer.TimeoutSeconds = %d, want 30", cfg.AgentReviewer.TimeoutSeconds)
	}

	wantProtected := []string{
		"intents/**",
		"policies/**",
		"intentguard.yaml",
		"intent.lock.json",
		".agents/hooks.json",
		".agents/rules/intentguard.md",
	}
	if len(cfg.ProtectedPaths) != len(wantProtected) {
		t.Fatalf("len(ProtectedPaths) = %d, want %d (%v)", len(cfg.ProtectedPaths), len(wantProtected), cfg.ProtectedPaths)
	}
	for i, want := range wantProtected {
		if cfg.ProtectedPaths[i] != want {
			t.Errorf("ProtectedPaths[%d] = %q, want %q", i, cfg.ProtectedPaths[i], want)
		}
	}
}

func TestDefault_ReturnsIndependentCopies(t *testing.T) {
	a := Default()
	b := Default()

	a.ProtectedPaths[0] = "mutated/**"
	a.Hook.Mode = "force_ask"

	if b.ProtectedPaths[0] == "mutated/**" {
		t.Error("mutating one Default() Config leaked into another (shared slice)")
	}
	if b.Hook.Mode != "deny" {
		t.Errorf("mutating one Default() Config leaked into another: Hook.Mode = %q", b.Hook.Mode)
	}
}

// ---------------------------------------------------------------------------
// MatchGlobWithGOOS
// ---------------------------------------------------------------------------

func TestMatchGlobWithGOOS_Table(t *testing.T) {
	const goos = "linux" // deterministic, case-sensitive

	cases := []struct {
		name    string
		pattern string
		path    string
		want    bool
	}{
		// intents/**
		{"intents double star direct child", "intents/**", "intents/foo.yaml", true},
		{"intents double star nested", "intents/**", "intents/nested/deep/foo.yaml", true},
		{"intents double star zero segments", "intents/**", "intents", true},
		{"intents double star other dir", "intents/**", "policies/foo.yaml", false},
		{"intents double star prefix sibling", "intents/**", "intentsx/foo.yaml", false},
		{"intents double star empty path", "intents/**", "", false},

		// policies/**
		{"policies double star direct child", "policies/**", "policies/rule.md", true},
		{"policies double star nested", "policies/**", "policies/team/strict.md", true},
		{"policies double star other dir", "policies/**", "policy/rule.md", false},
		{"policies double star prefix sibling", "policies/**", "policies-old/rule.md", false},

		// demo/**/artifacts/*.json
		{"artifacts glob one segment", "demo/**/artifacts/*.json", "demo/a/artifacts/x.json", true},
		{"artifacts glob zero segments", "demo/**/artifacts/*.json", "demo/artifacts/x.json", true},
		{"artifacts glob many segments", "demo/**/artifacts/*.json", "demo/a/b/c/artifacts/x.json", true},
		{"artifacts glob wrong depth", "demo/**/artifacts/*.json", "demo/a/artifacts/sub/x.json", false},
		{"artifacts glob wrong extension", "demo/**/artifacts/*.json", "demo/a/artifacts/x.txt", false},
		{"artifacts glob wrong dir", "demo/**/artifacts/*.json", "demo/a/other/x.json", false},
		{"artifacts glob wrong root", "demo/**/artifacts/*.json", "other/a/artifacts/x.json", false},

		// *.json (single segment wildcard)
		{"star json top level", "*.json", "intent.lock.json", true},
		{"star json nested", "*.json", "nested/intent.lock.json", false},
		{"star json other extension", "*.json", "intent.lock.yaml", false},
		{"star json empty", "*.json", "", false},

		// single segment * does not cross separators
		{"single star does not cross separator", "intents/*", "intents/a/b.yaml", false},
		{"single star matches one segment", "intents/*", "intents/a.yaml", true},

		// ? single character
		{"question mark matches one char", "intents/?.yaml", "intents/a.yaml", true},
		{"question mark rejects two chars", "intents/?.yaml", "intents/ab.yaml", false},
		{"question mark rejects zero chars", "intents/?.yaml", "intents/.yaml", false},

		// ./ prefix trimming
		{"leading dot slash on pattern", "./intents/**", "intents/foo.yaml", true},
		{"leading dot slash on path", "intents/**", "./intents/foo.yaml", true},
		{"leading dot slash on both", "./intents/**", "./intents/foo.yaml", true},

		// bare **
		{"bare double star matches anything", "**", "a/b/c.yaml", true},
		{"bare double star matches single", "**", "a.yaml", true},

		// literal patterns
		{"literal exact", "intentguard.yaml", "intentguard.yaml", true},
		{"literal mismatch", "intentguard.yaml", "intentguard.yml", false},
		{"literal nested path", ".agents/rules/intentguard.md", ".agents/rules/intentguard.md", true},
		{"literal nested path mismatch", ".agents/rules/intentguard.md", ".agents/rules/other.md", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := MatchGlobWithGOOS(tc.pattern, tc.path, goos)
			if got != tc.want {
				t.Errorf("MatchGlobWithGOOS(%q, %q, %q) = %v, want %v", tc.pattern, tc.path, goos, got, tc.want)
			}
		})
	}
}

func TestMatchGlobWithGOOS_CaseSensitivity(t *testing.T) {
	cases := []struct {
		name    string
		pattern string
		path    string
	}{
		{"pattern differs in case", "Intents/**", "intents/foo.yaml"},
		{"path differs in case", "intents/**", "INTENTS/foo.yaml"},
		{"both differ in case", "Intents/**", "INTENTS/FOO.yaml"},
		{"mixed case segment", "demo/**/Artifacts/*.JSON", "demo/a/artifacts/x.json"},
		{"lockfile case", "Intent.Lock.json", "intent.lock.json"},
	}

	for _, tc := range cases {
		t.Run(tc.name+"/windows", func(t *testing.T) {
			if !MatchGlobWithGOOS(tc.pattern, tc.path, "windows") {
				t.Errorf("expected case-insensitive match on windows for (%q, %q)", tc.pattern, tc.path)
			}
		})
		t.Run(tc.name+"/linux", func(t *testing.T) {
			if MatchGlobWithGOOS(tc.pattern, tc.path, "linux") {
				t.Errorf("expected case-sensitive mismatch on linux for (%q, %q)", tc.pattern, tc.path)
			}
		})
		t.Run(tc.name+"/darwin", func(t *testing.T) {
			if MatchGlobWithGOOS(tc.pattern, tc.path, "darwin") {
				t.Errorf("expected case-sensitive mismatch on darwin for (%q, %q)", tc.pattern, tc.path)
			}
		})
	}
}

func TestMatchGlobWithGOOS_WindowsStillStructural(t *testing.T) {
	// Lowercasing must not make the matcher ignore path structure.
	if MatchGlobWithGOOS("intents/**", "policies/foo.yaml", "windows") {
		t.Error("windows matching should still respect directory structure")
	}
	if MatchGlobWithGOOS("*.json", "nested/intent.lock.json", "windows") {
		t.Error("windows matching should still respect single-segment wildcards")
	}
	if MatchGlobWithGOOS("intents/*", "intents/a/b.yaml", "windows") {
		t.Error("windows matching should not let * cross separators")
	}
}

func TestMatchGlob_UsesRuntimeGOOS(t *testing.T) {
	cases := []struct {
		pattern string
		path    string
	}{
		{"intents/**", "intents/foo.yaml"},
		{"policies/**", "policies/rule.md"},
		{"demo/**/artifacts/*.json", "demo/a/artifacts/x.json"},
		{"*.json", "intent.lock.json"},
		{"demo/ledger-service/ledger.go", "demo/ledger-service/ledger.go"},
	}

	for _, tc := range cases {
		got := MatchGlob(tc.pattern, tc.path)
		want := MatchGlobWithGOOS(tc.pattern, tc.path, runtime.GOOS)
		if got != want {
			t.Errorf("MatchGlob(%q, %q) = %v, want %v (runtime.GOOS = %q)", tc.pattern, tc.path, got, want, runtime.GOOS)
		}
	}
}

func TestMatchGlobWithGOOS_DegenerateInputs(t *testing.T) {
	if MatchGlobWithGOOS("", "", "linux") {
		t.Error(`MatchGlobWithGOOS("", "", "linux") = true, want false`)
	}
	if MatchGlobWithGOOS("", "foo", "linux") {
		t.Error(`MatchGlobWithGOOS("", "foo", "linux") = true, want false`)
	}
	if !MatchGlobWithGOOS("**", "", "linux") {
		t.Error(`MatchGlobWithGOOS("**", "") = false, want true`)
	}
}

// ---------------------------------------------------------------------------
// NormalizeRelPath
// ---------------------------------------------------------------------------

func TestNormalizeRelPath(t *testing.T) {
	root := filepath.Join(string(filepath.Separator), "repo", "root")

	cases := []struct {
		name     string
		target   string
		wantRel  string
		wantOK   bool
	}{
		{"plain relative", "intents/foo.yaml", "intents/foo.yaml", true},
		{"leading dot slash", "./intents/foo.yaml", "intents/foo.yaml", true},
		{"dot dot inside", "intents/../intents/foo.yaml", "intents/foo.yaml", true},
		{"empty target is root", "", ".", true},
		{"dot target is root", ".", ".", true},
		{"parent escapes", "..", "", false},
		{"parent prefixed escapes", "../outside.yaml", "", false},
		{"deep escape", "a/../../x.yaml", "", false},
		{"nested relative", "demo/ledger-service/ledger.go", "demo/ledger-service/ledger.go", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rel, ok := NormalizeRelPath(root, tc.target)
			if ok != tc.wantOK {
				t.Fatalf("NormalizeRelPath(%q, %q) ok = %v, want %v", root, tc.target, ok, tc.wantOK)
			}
			if ok && rel != tc.wantRel {
				t.Errorf("NormalizeRelPath(%q, %q) rel = %q, want %q", root, tc.target, rel, tc.wantRel)
			}
			if !ok && rel != "" {
				t.Errorf("NormalizeRelPath(%q, %q) returned non-empty rel %q on failure", root, tc.target, rel)
			}
		})
	}
}

func TestNormalizeRelPath_AbsoluteUnderRoot(t *testing.T) {
	root := mustMkdir(t, t.TempDir())
	abs := filepath.Join(root, "intents", "foo.yaml")

	rel, ok := NormalizeRelPath(root, abs)
	if !ok {
		t.Fatalf("NormalizeRelPath(%q, %q) ok = false, want true", root, abs)
	}
	want := filepath.ToSlash(filepath.Join("intents", "foo.yaml"))
	if rel != want {
		t.Errorf("rel = %q, want %q", rel, want)
	}
}

func TestNormalizeRelPath_AbsoluteOutsideRoot(t *testing.T) {
	root := mustMkdir(t, filepath.Join(t.TempDir(), "repo"))
	outside := filepath.Join(filepath.Dir(root), "outside.yaml")

	rel, ok := NormalizeRelPath(root, outside)
	if ok {
		t.Fatalf("NormalizeRelPath(%q, %q) ok = true, want false (rel = %q)", root, outside, rel)
	}
	if rel != "" {
		t.Errorf("rel = %q, want empty on failure", rel)
	}
}

// ---------------------------------------------------------------------------
// IsProtectedPath
// ---------------------------------------------------------------------------

func TestIsProtectedPath_RelativePaths(t *testing.T) {
	root := mustMkdir(t, t.TempDir())
	cfg := Default()

	protected := []struct {
		path    string
		pattern string
	}{
		{"intents/foo.yaml", "intents/**"},
		{"intents/nested/deep/foo.yaml", "intents/**"},
		{"policies/rule.md", "policies/**"},
		{"policies/team/strict.md", "policies/**"},
		{"intentguard.yaml", "intentguard.yaml"},
		{"intent.lock.json", "intent.lock.json"},
		{".agents/hooks.json", ".agents/hooks.json"},
		{".agents/rules/intentguard.md", ".agents/rules/intentguard.md"},
	}

	for _, tc := range protected {
		t.Run("protected/"+tc.path, func(t *testing.T) {
			ok, pat := cfg.IsProtectedPath(root, tc.path)
			if !ok {
				t.Fatalf("IsProtectedPath(%q) = false, want true", tc.path)
			}
			if pat != tc.pattern {
				t.Errorf("matched pattern = %q, want %q", pat, tc.pattern)
			}
		})
	}

	unprotected := []string{
		"demo/ledger-service/ledger.go",
		"demo/ledger-service/main_test.go",
		"README.md",
		"go.mod",
		"go.sum",
		"cmd/intentguard/main.go",
		"intents.yaml",
		"src/intents/foo.yaml",
		".",
	}

	for _, p := range unprotected {
		t.Run("unprotected/"+p, func(t *testing.T) {
			ok, pat := cfg.IsProtectedPath(root, p)
			if ok {
				t.Fatalf("IsProtectedPath(%q) = true (pattern %q), want false", p, pat)
			}
			if pat != "" {
				t.Errorf("IsProtectedPath(%q) returned pattern %q, want empty", p, pat)
			}
		})
	}
}

func TestIsProtectedPath_AbsolutePathsUnderRoot(t *testing.T) {
	root := mustMkdir(t, t.TempDir())
	cfg := Default()

	cases := []struct {
		rel  string
		want bool
	}{
		{filepath.Join("intents", "foo.yaml"), true},
		{filepath.Join("intents", "nested", "foo.yaml"), true},
		{filepath.Join("policies", "rule.md"), true},
		{filepath.Join("intentguard.yaml"), true},
		{filepath.Join("intent.lock.json"), true},
		{filepath.Join("demo", "ledger-service", "ledger.go"), false},
		{filepath.Join("README.md"), false},
	}

	for _, tc := range cases {
		abs := filepath.Join(root, tc.rel)
		t.Run(abs, func(t *testing.T) {
			ok, _ := cfg.IsProtectedPath(root, abs)
			if ok != tc.want {
				t.Errorf("IsProtectedPath(%q) = %v, want %v", abs, ok, tc.want)
			}
		})
	}
}

func TestIsProtectedPath_PathsOutsideRoot(t *testing.T) {
	root := mustMkdir(t, filepath.Join(t.TempDir(), "repo"))
	cfg := Default()

	outside := []string{
		"..",
		"../outside.yaml",
		"../repo-secrets/intent.lock.json",
		filepath.Join("..", "intentguard.yaml"),
		"a/../../escape.yaml",
	}

	for _, p := range outside {
		t.Run(p, func(t *testing.T) {
			ok, pat := cfg.IsProtectedPath(root, p)
			if ok {
				t.Fatalf("IsProtectedPath(%q) = true (pattern %q), want false for escaping path", p, pat)
			}
			if pat != "" {
				t.Errorf("IsProtectedPath(%q) returned pattern %q, want empty", p, pat)
			}
		})
	}

	absOutside := filepath.Join(filepath.Dir(root), "intent.lock.json")
	ok, pat := cfg.IsProtectedPath(root, absOutside)
	if ok {
		t.Fatalf("IsProtectedPath(%q) = true (pattern %q), want false for absolute path outside root", absOutside, pat)
	}
	if pat != "" {
		t.Errorf("returned pattern %q, want empty", pat)
	}
}

func TestIsProtectedPath_CustomConfig(t *testing.T) {
	root := mustMkdir(t, t.TempDir())

	cfg := &Config{
		Version:        2,
		ProtectedPaths: []string{"secrets/**", "*.pem"},
		IntentsDir:     "specs",
		Lockfile:       "custom.lock.json",
		Hook:           HookConfig{Mode: "deny"},
	}

	protected := []struct {
		path    string
		pattern string
	}{
		{"secrets/key.pem", "secrets/**"},
		{"secrets/a/b/key.txt", "secrets/**"},
		{"server.pem", "*.pem"},
		{"custom.lock.json", "custom.lock.json"},
		{"intentguard.yaml", "intentguard.yaml"},
	}

	for _, tc := range protected {
		t.Run("protected/"+tc.path, func(t *testing.T) {
			ok, pat := cfg.IsProtectedPath(root, tc.path)
			if !ok {
				t.Fatalf("IsProtectedPath(%q) = false, want true", tc.path)
			}
			if pat != tc.pattern {
				t.Errorf("matched pattern = %q, want %q", pat, tc.pattern)
			}
		})
	}

	unprotected := []string{
		"intents/foo.yaml",
		"policies/rule.md",
		"intent.lock.json",
		".agents/hooks.json",
		"certs/server.pem", // * does not cross separators
		"demo/ledger-service/ledger.go",
	}

	for _, p := range unprotected {
		t.Run("unprotected/"+p, func(t *testing.T) {
			ok, pat := cfg.IsProtectedPath(root, p)
			if ok {
				t.Fatalf("IsProtectedPath(%q) = true (pattern %q), want false", p, pat)
			}
			if pat != "" {
				t.Errorf("returned pattern %q, want empty", p)
			}
		})
	}
}

func TestIsProtectedPath_EmptyProtectedPathsStillGuardsCoreFiles(t *testing.T) {
	root := mustMkdir(t, t.TempDir())
	cfg := &Config{Version: 1, Lockfile: "intent.lock.json"}

	for _, p := range []string{"intent.lock.json", "intentguard.yaml"} {
		ok, pat := cfg.IsProtectedPath(root, p)
		if !ok {
			t.Errorf("IsProtectedPath(%q) = false, want true", p)
		}
		if pat != p {
			t.Errorf("matched pattern = %q, want %q", pat, p)
		}
	}

	ok, _ := cfg.IsProtectedPath(root, "demo/ledger-service/ledger.go")
	if ok {
		t.Error("IsProtectedPath for an ordinary source file = true, want false")
	}
}

func TestIsProtectedPath_WindowsBackslashPaths(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("backslash is only a path separator on Windows")
	}

	root := mustMkdir(t, t.TempDir())
	cfg := Default()

	cases := []struct {
		path string
		want bool
	}{
		{`intents\foo.yaml`, true},
		{`intents\nested\foo.yaml`, true},
		{`policies\rules\strict.md`, true},
		{`intent.lock.json`, true},
		{`intentguard.yaml`, true},
		{`demo\ledger-service\ledger.go`, false},
		{`..\outside.yaml`, false},
		{`src\intents\foo.yaml`, false},
	}

	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			ok, _ := cfg.IsProtectedPath(root, tc.path)
			if ok != tc.want {
				t.Errorf("IsProtectedPath(%q) = %v, want %v", tc.path, ok, tc.want)
			}
		})
	}

	// Absolute Windows path built with filepath.Join uses backslashes.
	abs := filepath.Join(root, "intents", "foo.yaml")
	if !strings.Contains(abs, `\`) {
		t.Fatalf("expected backslash separators in %q on Windows", abs)
	}
	if ok, _ := cfg.IsProtectedPath(root, abs); !ok {
		t.Errorf("IsProtectedPath(%q) = false, want true", abs)
	}
}

func TestIsProtectedPath_BackslashOnPOSIXIsLiteral(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("backslash is a path separator on Windows")
	}

	root := mustMkdir(t, t.TempDir())
	cfg := Default()

	ok, pat := cfg.IsProtectedPath(root, `intents\foo.yaml`)
	if ok {
		t.Errorf("IsProtectedPath(%q) = true (pattern %q), want false: backslash is not a separator on POSIX", `intents\foo.yaml`, pat)
	}
}

func TestIsProtectedPath_WindowsCaseInsensitive(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("case-insensitive globbing only applies on Windows")
	}

	root := mustMkdir(t, t.TempDir())
	cfg := Default()

	ok, _ := cfg.IsProtectedPath(root, "INTENTS/foo.yaml")
	if !ok {
		t.Error("IsProtectedPath(\"INTENTS/foo.yaml\") = false on Windows, want true")
	}
}

// ---------------------------------------------------------------------------
// Load
// ---------------------------------------------------------------------------

func TestLoad_MissingFileReturnsDefaults(t *testing.T) {
	root := mustMkdir(t, t.TempDir())

	cfg, err := Load(root)
	if err != nil {
		t.Fatalf("Load(%q) returned error: %v", root, err)
	}
	if cfg == nil {
		t.Fatal("Load returned nil config")
	}

	want := Default()
	if cfg.Version != want.Version {
		t.Errorf("Version = %d, want %d", cfg.Version, want.Version)
	}
	if cfg.IntentsDir != want.IntentsDir {
		t.Errorf("IntentsDir = %q, want %q", cfg.IntentsDir, want.IntentsDir)
	}
	if cfg.Lockfile != want.Lockfile {
		t.Errorf("Lockfile = %q, want %q", cfg.Lockfile, want.Lockfile)
	}
	if cfg.ProposalsDir != want.ProposalsDir {
		t.Errorf("ProposalsDir = %q, want %q", cfg.ProposalsDir, want.ProposalsDir)
	}
	if cfg.AuditLog != want.AuditLog {
		t.Errorf("AuditLog = %q, want %q", cfg.AuditLog, want.AuditLog)
	}
	if cfg.Hook.Mode != "deny" {
		t.Errorf("Hook.Mode = %q, want %q", cfg.Hook.Mode, "deny")
	}
	if cfg.AgentReviewer.Backend != "mock" {
		t.Errorf("AgentReviewer.Backend = %q, want %q", cfg.AgentReviewer.Backend, "mock")
	}
	if cfg.AgentReviewer.TimeoutSeconds != 30 {
		t.Errorf("AgentReviewer.TimeoutSeconds = %d, want 30", cfg.AgentReviewer.TimeoutSeconds)
	}
	if len(cfg.ProtectedPaths) != len(want.ProtectedPaths) {
		t.Errorf("ProtectedPaths = %v, want %v", cfg.ProtectedPaths, want.ProtectedPaths)
	}
}

func TestLoad_CustomYAMLOverride(t *testing.T) {
	root := mustMkdir(t, t.TempDir())

	yamlBody := `version: 2
protected_paths:
  - "secrets/**"
  - "*.pem"
intents_dir: "specs"
lockfile: "custom.lock.json"
proposals_dir: ".ig/proposals"
audit_log: ".ig/audit.jsonl"
hook:
  mode: "force_ask"
evidence:
  probes:
    - name: "unit"
      command: "go test ./..."
      dir: "."
      output_path: ".ig/unit.txt"
    - name: "lint"
      command: "golangci-lint run"
      dir: "."
      output_path: ".ig/lint.txt"
  runtime_globs:
    - "cmd/**/main.go"
  test_globs:
    - "**/*_test.go"
  repo_config_globs:
    - "go.mod"
agent_reviewer:
  backend: "openai-compat"
  endpoint: "https://example.test/v1/chat/completions"
  model: "gpt-test"
  api_key_env: "IG_KEY"
  command: ""
  timeout_seconds: 90
`
	mustWriteFile(t, root, "intentguard.yaml", yamlBody)

	cfg, err := Load(root)
	if err != nil {
		t.Fatalf("Load(%q) returned error: %v", root, err)
	}

	if cfg.Version != 2 {
		t.Errorf("Version = %d, want 2", cfg.Version)
	}
	if len(cfg.ProtectedPaths) != 2 || cfg.ProtectedPaths[0] != "secrets/**" || cfg.ProtectedPaths[1] != "*.pem" {
		t.Errorf("ProtectedPaths = %v, want [secrets/** *.pem]", cfg.ProtectedPaths)
	}
	if cfg.IntentsDir != "specs" {
		t.Errorf("IntentsDir = %q, want %q", cfg.IntentsDir, "specs")
	}
	if cfg.Lockfile != "custom.lock.json" {
		t.Errorf("Lockfile = %q, want %q", cfg.Lockfile, "custom.lock.json")
	}
	if cfg.ProposalsDir != ".ig/proposals" {
		t.Errorf("ProposalsDir = %q, want %q", cfg.ProposalsDir, ".ig/proposals")
	}
	if cfg.AuditLog != ".ig/audit.jsonl" {
		t.Errorf("AuditLog = %q, want %q", cfg.AuditLog, ".ig/audit.jsonl")
	}
	if cfg.Hook.Mode != "force_ask" {
		t.Errorf("Hook.Mode = %q, want %q", cfg.Hook.Mode, "force_ask")
	}

	if len(cfg.Evidence.Probes) != 2 {
		t.Fatalf("len(Evidence.Probes) = %d, want 2", len(cfg.Evidence.Probes))
	}
	if cfg.Evidence.Probes[0].Name != "unit" ||
		cfg.Evidence.Probes[0].Command != "go test ./..." ||
		cfg.Evidence.Probes[0].Dir != "." ||
		cfg.Evidence.Probes[0].OutputPath != ".ig/unit.txt" {
		t.Errorf("Evidence.Probes[0] = %+v", cfg.Evidence.Probes[0])
	}
	if cfg.Evidence.Probes[1].Name != "lint" || cfg.Evidence.Probes[1].Command != "golangci-lint run" {
		t.Errorf("Evidence.Probes[1] = %+v", cfg.Evidence.Probes[1])
	}
	if len(cfg.Evidence.RuntimeGlobs) != 1 || cfg.Evidence.RuntimeGlobs[0] != "cmd/**/main.go" {
		t.Errorf("Evidence.RuntimeGlobs = %v", cfg.Evidence.RuntimeGlobs)
	}
	if len(cfg.Evidence.TestGlobs) != 1 || cfg.Evidence.TestGlobs[0] != "**/*_test.go" {
		t.Errorf("Evidence.TestGlobs = %v", cfg.Evidence.TestGlobs)
	}
	if len(cfg.Evidence.RepoConfigGlobs) != 1 || cfg.Evidence.RepoConfigGlobs[0] != "go.mod" {
		t.Errorf("Evidence.RepoConfigGlobs = %v", cfg.Evidence.RepoConfigGlobs)
	}

	if cfg.AgentReviewer.Backend != "openai-compat" {
		t.Errorf("AgentReviewer.Backend = %q, want %q", cfg.AgentReviewer.Backend, "openai-compat")
	}
	if cfg.AgentReviewer.Endpoint != "https://example.test/v1/chat/completions" {
		t.Errorf("AgentReviewer.Endpoint = %q", cfg.AgentReviewer.Endpoint)
	}
	if cfg.AgentReviewer.Model != "gpt-test" {
		t.Errorf("AgentReviewer.Model = %q", cfg.AgentReviewer.Model)
	}
	if cfg.AgentReviewer.APIKeyEnv != "IG_KEY" {
		t.Errorf("AgentReviewer.APIKeyEnv = %q", cfg.AgentReviewer.APIKeyEnv)
	}
	if cfg.AgentReviewer.TimeoutSeconds != 90 {
		t.Errorf("AgentReviewer.TimeoutSeconds = %d, want 90", cfg.AgentReviewer.TimeoutSeconds)
	}

	// The overridden config must drive IsProtectedPath accordingly.
	if ok, pat := cfg.IsProtectedPath(root, "secrets/key.pem"); !ok || pat != "secrets/**" {
		t.Errorf("IsProtectedPath(secrets/key.pem) = (%v, %q), want (true, %q)", ok, pat, "secrets/**")
	}
	if ok, _ := cfg.IsProtectedPath(root, "intents/foo.yaml"); ok {
		t.Error("IsProtectedPath(intents/foo.yaml) = true, want false after override")
	}
}

func TestLoad_PartialYAMLPreservesDefaults(t *testing.T) {
	root := mustMkdir(t, t.TempDir())
	mustWriteFile(t, root, "intentguard.yaml", "version: 3\nhook:\n  mode: force_ask\n")

	cfg, err := Load(root)
	if err != nil {
		t.Fatalf("Load(%q) returned error: %v", root, err)
	}

	if cfg.Version != 3 {
		t.Errorf("Version = %d, want 3", cfg.Version)
	}
	if cfg.Hook.Mode != "force_ask" {
		t.Errorf("Hook.Mode = %q, want %q", cfg.Hook.Mode, "force_ask")
	}
	if cfg.IntentsDir != "intents" {
		t.Errorf("IntentsDir = %q, want default %q", cfg.IntentsDir, "intents")
	}
	if cfg.Lockfile != "intent.lock.json" {
		t.Errorf("Lockfile = %q, want default %q", cfg.Lockfile, "intent.lock.json")
	}
	if cfg.AgentReviewer.Backend != "mock" {
		t.Errorf("AgentReviewer.Backend = %q, want default %q", cfg.AgentReviewer.Backend, "mock")
	}
	if cfg.AgentReviewer.TimeoutSeconds != 30 {
		t.Errorf("AgentReviewer.TimeoutSeconds = %d, want default 30", cfg.AgentReviewer.TimeoutSeconds)
	}
	found := false
	for _, p := range cfg.ProtectedPaths {
		if p == "intents/**" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("ProtectedPaths = %v, want it to contain %q", cfg.ProtectedPaths, "intents/**")
	}
}

func TestLoad_HookModeDenyExplicit(t *testing.T) {
	root := mustMkdir(t, t.TempDir())
	mustWriteFile(t, root, "intentguard.yaml", "hook:\n  mode: deny\n")

	cfg, err := Load(root)
	if err != nil {
		t.Fatalf("Load(%q) returned error: %v", root, err)
	}
	if cfg.Hook.Mode != "deny" {
		t.Errorf("Hook.Mode = %q, want %q", cfg.Hook.Mode, "deny")
	}
}

func TestLoad_InvalidHookMode(t *testing.T) {
	cases := []struct {
		name string
		body string
		mode string
	}{
		{"unknown mode", "hook:\n  mode: allow_all\n", "allow_all"},
		{"empty mode", "hook:\n  mode: \"\"\n", ""},
		{"uppercase deny", "hook:\n  mode: DENY\n", "DENY"},
		{"force-ask hyphenated", "hook:\n  mode: force-ask\n", "force-ask"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := mustMkdir(t, t.TempDir())
			mustWriteFile(t, root, "intentguard.yaml", tc.body)

			cfg, err := Load(root)
			if err == nil {
				t.Fatalf("Load(%q) with mode %q returned no error (cfg = %+v)", root, tc.mode, cfg)
			}
			if cfg != nil {
				t.Errorf("Load returned non-nil config alongside error")
			}
			if !strings.Contains(err.Error(), "invalid hook mode") {
				t.Errorf("error = %q, want it to mention %q", err.Error(), "invalid hook mode")
			}
			if !strings.Contains(err.Error(), "intentguard.yaml") {
				t.Errorf("error = %q, want it to mention the config file name", err.Error())
			}
		})
	}
}

func TestLoad_MalformedYAMLErrors(t *testing.T) {
	root := mustMkdir(t, t.TempDir())
	mustWriteFile(t, root, "intentguard.yaml", "hook:\n\tmode: deny\n")

	cfg, err := Load(root)
	if err == nil {
		t.Fatalf("Load(%q) with malformed YAML returned no error (cfg = %+v)", root, cfg)
	}
	if !strings.Contains(err.Error(), "parsing") {
		t.Errorf("error = %q, want it to mention %q", err.Error(), "parsing")
	}
	if !strings.Contains(err.Error(), "intentguard.yaml") {
		t.Errorf("error = %q, want it to mention the config file name", err.Error())
	}
}

func TestLoad_ConfigFileIsDirectory(t *testing.T) {
	root := mustMkdir(t, t.TempDir())
	if err := os.MkdirAll(filepath.Join(root, "intentguard.yaml"), 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	cfg, err := Load(root)
	if err == nil {
		t.Fatalf("Load(%q) with a directory config returned no error (cfg = %+v)", root, cfg)
	}
	if cfg != nil {
		t.Error("Load returned non-nil config alongside error")
	}
	if !strings.Contains(err.Error(), "reading") {
		t.Errorf("error = %q, want it to mention %q", err.Error(), "reading")
	}
}

func TestLoad_EmptyFileUsesDefaults(t *testing.T) {
	root := mustMkdir(t, t.TempDir())
	mustWriteFile(t, root, "intentguard.yaml", "")

	cfg, err := Load(root)
	if err != nil {
		t.Fatalf("Load(%q) with empty file returned error: %v", root, err)
	}
	if cfg.Hook.Mode != "deny" {
		t.Errorf("Hook.Mode = %q, want default %q", cfg.Hook.Mode, "deny")
	}
	if cfg.Version != 1 {
		t.Errorf("Version = %d, want default 1", cfg.Version)
	}
}

func TestLoad_DoesNotMutateSharedDefaults(t *testing.T) {
	before := Default()
	snapshot := append([]string(nil), before.ProtectedPaths...)

	root := mustMkdir(t, t.TempDir())
	mustWriteFile(t, root, "intentguard.yaml", "protected_paths:\n  - \"only/**\"\n")

	if _, err := Load(root); err != nil {
		t.Fatalf("Load: %v", err)
	}

	if len(before.ProtectedPaths) != len(snapshot) {
		t.Fatalf("Default().ProtectedPaths mutated: %v", before.ProtectedPaths)
	}
	for i := range snapshot {
		if before.ProtectedPaths[i] != snapshot[i] {
			t.Errorf("Default().ProtectedPaths[%d] = %q, want %q", i, before.ProtectedPaths[i], snapshot[i])
		}
	}
}

// ---------------------------------------------------------------------------
// FindRepoRoot
// ---------------------------------------------------------------------------

func TestFindRepoRoot_FindsIntentGuardMarker(t *testing.T) {
	root := mustMkdir(t, t.TempDir())
	mustWriteFile(t, root, "intentguard.yaml", "version: 1\n")
	nested := mustMkdir(t, filepath.Join(root, "a", "b", "c"))

	got, err := FindRepoRoot(nested)
	if err != nil {
		t.Fatalf("FindRepoRoot(%q): %v", nested, err)
	}
	if got != root {
		t.Errorf("FindRepoRoot(%q) = %q, want %q", nested, got, root)
	}
}

func TestFindRepoRoot_FindsGitMarker(t *testing.T) {
	root := mustMkdir(t, t.TempDir())
	mustMkdir(t, filepath.Join(root, ".git"))
	nested := mustMkdir(t, filepath.Join(root, "pkg", "sub"))

	got, err := FindRepoRoot(nested)
	if err != nil {
		t.Fatalf("FindRepoRoot(%q): %v", nested, err)
	}
	if got != root {
		t.Errorf("FindRepoRoot(%q) = %q, want %q", nested, got, root)
	}
}

func TestFindRepoRoot_PrefersIntentGuardOverGit(t *testing.T) {
	root := mustMkdir(t, t.TempDir())
	mustWriteFile(t, root, "intentguard.yaml", "version: 1\n")
	mustMkdir(t, filepath.Join(root, ".git"))

	got, err := FindRepoRoot(root)
	if err != nil {
		t.Fatalf("FindRepoRoot(%q): %v", root, err)
	}
	if got != root {
		t.Errorf("FindRepoRoot(%q) = %q, want %q", root, got, root)
	}
}

func TestFindRepoRoot_StartDirIsRoot(t *testing.T) {
	root := mustMkdir(t, t.TempDir())
	mustWriteFile(t, root, "intentguard.yaml", "version: 1\n")

	got, err := FindRepoRoot(root)
	if err != nil {
		t.Fatalf("FindRepoRoot(%q): %v", root, err)
	}
	if got != root {
		t.Errorf("FindRepoRoot(%q) = %q, want %q", root, got, root)
	}
}

func TestFindRepoRoot_NoMarker(t *testing.T) {
	base := mustMkdir(t, t.TempDir())
	deep := mustMkdir(t, filepath.Join(base, "a", "b", "c"))

	got, err := FindRepoRoot(deep)
	if err != nil {
		// No markers anywhere up the tree: the expected outcome.
		if !strings.Contains(err.Error(), "no intentguard.yaml or .git found") {
			t.Errorf("error = %q, want it to describe the missing markers", err.Error())
		}
		return
	}

	// A marker exists in an ancestor; the result must be that ancestor.
	rel, rerr := filepath.Rel(got, deep)
	if rerr != nil {
		t.Fatalf("filepath.Rel(%q, %q): %v", got, deep, rerr)
	}
	if rel == ".." || strings.HasPrefix(rel, "../") {
		t.Fatalf("FindRepoRoot(%q) = %q, which is not an ancestor of %q", deep, got, deep)
	}
}

func TestFindRepoRoot_RelativeStartDir(t *testing.T) {
	root := mustMkdir(t, t.TempDir())
	mustWriteFile(t, root, "intentguard.yaml", "version: 1\n")
	nested := mustMkdir(t, filepath.Join(root, "x", "y"))

	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	if err := os.Chdir(nested); err != nil {
		t.Fatalf("Chdir(%q): %v", nested, err)
	}
	defer func() {
		if err := os.Chdir(wd); err != nil {
			t.Fatalf("restoring working directory: %v", err)
		}
	}()

	got, err := FindRepoRoot(".")
	if err != nil {
		t.Fatalf("FindRepoRoot(%q): %v", ".", err)
	}
	// Canonicalize both paths so symlinked temp dirs (e.g. macOS /var ->
	// /private/var) do not produce spurious mismatches.
	if resolved, err := filepath.EvalSymlinks(got); err == nil {
		got = resolved
	}
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = resolved
	}
	if got != root {
		t.Errorf("FindRepoRoot(%q) = %q, want %q", ".", got, root)
	}
}

// ---------------------------------------------------------------------------
// Integration: Load + IsProtectedPath
// ---------------------------------------------------------------------------

func TestLoadThenProtect(t *testing.T) {
	root := mustMkdir(t, t.TempDir())
	mustWriteFile(t, root, "intentguard.yaml", `version: 1
protected_paths:
  - "intents/**"
  - "policies/**"
hook:
  mode: force_ask
`)

	cfg, err := Load(root)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	shouldProtect := []string{
		"intents/ledger-service.yaml",
		"policies/strict.md",
		"intentguard.yaml",
		"intent.lock.json",
	}
	for _, p := range shouldProtect {
		if ok, pat := cfg.IsProtectedPath(root, p); !ok {
			t.Errorf("IsProtectedPath(%q) = false, want true", p)
		} else if pat == "" {
			t.Errorf("IsProtectedPath(%q) returned empty pattern", p)
		}
	}

	shouldNotProtect := []string{
		"demo/ledger-service/ledger.go",
		"demo/ledger-service/ledger_test.go",
		"README.md",
	}
	for _, p := range shouldNotProtect {
		if ok, pat := cfg.IsProtectedPath(root, p); ok {
			t.Errorf("IsProtectedPath(%q) = true (pattern %q), want false", p, pat)
		}
	}
}

// ---------------------------------------------------------------------------
// Regression tests
// ---------------------------------------------------------------------------

func TestNormalizeRelPathRelativeRootAbsoluteTarget(t *testing.T) {
	root := mustMkdir(t, t.TempDir())

	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}

	parent := filepath.Dir(root)
	if err := os.Chdir(parent); err != nil {
		t.Fatalf("Chdir(%q): %v", parent, err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(wd); err != nil {
			t.Fatalf("restoring working directory: %v", err)
		}
	})

	relRoot := filepath.Base(root)
	target := filepath.Join(root, "intents", "INV-001.md")

	rel, ok := NormalizeRelPath(relRoot, target)
	if !ok {
		t.Fatalf("NormalizeRelPath(%q, %q) ok = false, want true", relRoot, target)
	}
	if rel != "intents/INV-001.md" {
		t.Errorf("NormalizeRelPath(%q, %q) = %q, want %q", relRoot, target, rel, "intents/INV-001.md")
	}
}

func TestMatchGlobBackslashesInPattern(t *testing.T) {
	if !MatchGlobWithGOOS("intents\\**", "intents/INV-001.md", "linux") {
		t.Errorf("MatchGlobWithGOOS(%q, %q, %q) = false, want true", `intents\**`, "intents/INV-001.md", "linux")
	}
	if !MatchGlobWithGOOS("intents\\invariants\\*.md", "intents/invariants/a.md", "windows") {
		t.Errorf("MatchGlobWithGOOS(%q, %q, %q) = false, want true", `intents\invariants\*.md`, "intents/invariants/a.md", "windows")
	}
}

func TestLoadRejectsInvalidBackendAndEscapingLockfile(t *testing.T) {
	root := mustMkdir(t, t.TempDir())

	mustWriteFile(t, root, "intentguard.yaml", `version: 1
agent_reviewer:
  backend: bogus
`)
	if _, err := Load(root); err == nil {
		t.Errorf("Load with invalid agent_reviewer.backend: want error, got nil")
	}

	mustWriteFile(t, root, "intentguard.yaml", `version: 1
lockfile: "../outside.json"
`)
	if _, err := Load(root); err == nil {
		t.Errorf("Load with escaping lockfile: want error, got nil")
	}
}

func TestMatchGlobWithGOOS_BackslashInRelPath(t *testing.T) {
	if MatchGlobWithGOOS("intents/**", `intents\foo.yaml`, "linux") {
		t.Errorf("MatchGlobWithGOOS(%q, %q, %q) = true, want false", "intents/**", `intents\foo.yaml`, "linux")
	}
	if MatchGlobWithGOOS("intents/**", `intents\foo.yaml`, "darwin") {
		t.Errorf("MatchGlobWithGOOS(%q, %q, %q) = true, want false", "intents/**", `intents\foo.yaml`, "darwin")
	}
	if !MatchGlobWithGOOS("intents/**", `intents\foo.yaml`, "windows") {
		t.Errorf("MatchGlobWithGOOS(%q, %q, %q) = false, want true", "intents/**", `intents\foo.yaml`, "windows")
	}
}

func TestNormalizeRelPath_SymlinkedRepoRootAlias(t *testing.T) {
	base := t.TempDir()
	realRoot := mustMkdir(t, filepath.Join(base, "real"))
	aliasRoot := filepath.Join(base, "alias")
	if err := os.Symlink(realRoot, aliasRoot); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}

	rel, ok := NormalizeRelPath(aliasRoot, filepath.Join(realRoot, "intents", "INV-001.md"))
	if !ok || rel != "intents/INV-001.md" {
		t.Errorf("NormalizeRelPath(aliasRoot, realRoot/intents/INV-001.md) = (%q, %t), want (%q, true)", rel, ok, "intents/INV-001.md")
	}

	rel, ok = NormalizeRelPath(realRoot, filepath.Join(aliasRoot, "intents", "INV-001.md"))
	if !ok || rel != "intents/INV-001.md" {
		t.Errorf("NormalizeRelPath(realRoot, aliasRoot/intents/INV-001.md) = (%q, %t), want (%q, true)", rel, ok, "intents/INV-001.md")
	}

	rel, ok = NormalizeRelPath(aliasRoot, filepath.Join(base, "outside", "INV-001.md"))
	if ok || rel != "" {
		t.Errorf("NormalizeRelPath(aliasRoot, base/outside/INV-001.md) = (%q, %t), want (\"\", false)", rel, ok)
	}
}