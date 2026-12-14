package evidence

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rserva/intentguard/internal/config"
)

// writeTestFile writes content to path, creating parent directories as needed.
func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("MkdirAll(%q): %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile(%q): %v", path, err)
	}
}

// readTestFile reads path and fails the test if it cannot be read.
func readTestFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile(%q): %v", path, err)
	}
	return string(data)
}

// TestCollectDiffPreservesFirstLineUnstagedModification guards against the
// classic porcelain-parsing bug where the leading status column of the very
// first line of `git status --porcelain` is mishandled, producing a truncated
// filename such as "lpha.go" or misclassifying an unstaged edit as staged.
func TestCollectDiffPreservesFirstLineUnstagedModification(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skipf("git is not available in PATH: %v", err)
	}

	repo := t.TempDir()
	t.Cleanup(func() {
		_ = filepath.WalkDir(filepath.Join(repo, ".git"), func(p string, d fs.DirEntry, err error) error {
			if err == nil {
				_ = os.Chmod(p, 0o700)
			}
			return nil
		})
	})

	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1")

		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr

		if err := cmd.Run(); err != nil {
			t.Fatalf("git %s failed: %v\nstdout: %s\nstderr: %s",
				strings.Join(args, " "), err, stdout.String(), stderr.String())
		}
		return stdout.String()
	}

	git("init", "-q")
	git("config", "user.name", "IntentGuard Test")
	git("config", "user.email", "intentguard-test@example.com")
	git("config", "commit.gpgsign", "false")

	writeTestFile(t, filepath.Join(repo, "alpha.go"),
		"package main\n\nfunc Alpha() string { return \"alpha\" }\n")
	writeTestFile(t, filepath.Join(repo, "beta.go"),
		"package main\n\nfunc Beta() string { return \"beta\" }\n")

	git("add", "--", "alpha.go", "beta.go")
	git("commit", "-q", "-m", "initial commit")

	// Modify ONLY alpha.go so that it is the first (and only) porcelain line
	// and is reported as an unstaged modification (" M alpha.go").
	writeTestFile(t, filepath.Join(repo, "alpha.go"),
		"package main\n\nfunc Alpha() string { return \"alpha-modified\" }\n")

	status := git("status", "--porcelain")
	firstLine := strings.SplitN(strings.TrimRight(status, "\r\n"), "\n", 2)[0]
	if firstLine != " M alpha.go" {
		t.Fatalf("git status --porcelain first line = %q, want %q (full status: %q)",
			firstLine, " M alpha.go", status)
	}

	diff, err := collectDiff(context.Background(), repo)
	if err != nil {
		t.Fatalf("collectDiff returned unexpected error: %v", err)
	}

	gotUnstaged, ok := diff["unstaged_files"].([]string)
	if !ok {
		t.Fatalf("diff[\"unstaged_files\"] has unexpected type %T", diff["unstaged_files"])
	}
	if len(gotUnstaged) != 1 || gotUnstaged[0] != "alpha.go" {
		t.Errorf("unstaged_files = %#v, want [\"alpha.go\"]", gotUnstaged)
	}

	gotStaged, ok := diff["staged_files"].([]string)
	if !ok {
		t.Fatalf("diff[\"staged_files\"] has unexpected type %T", diff["staged_files"])
	}
	if len(gotStaged) != 0 {
		t.Errorf("staged_files = %#v, want an empty slice (alpha.go was never staged)", gotStaged)
	}

	gotChanged, ok := diff["changed_files"].([]string)
	if !ok {
		t.Fatalf("diff[\"changed_files\"] has unexpected type %T", diff["changed_files"])
	}
	if len(gotChanged) != 1 || gotChanged[0] != "alpha.go" {
		t.Errorf("changed_files = %#v, want [\"alpha.go\"] (must not be truncated to \"lpha.go\")",
			gotChanged)
	}
}

// TestRunProbesRejectsEscapingPathsAndDoesNotClobberOnFailure verifies that
// probes cannot write outside the repository root, that protected intent files
// are refused by Collect, and that a failing probe never overwrites an
// existing output artifact.
func TestRunProbesRejectsEscapingPathsAndDoesNotClobberOnFailure(t *testing.T) {
	repo := t.TempDir()
	t.Cleanup(func() {
		_ = filepath.WalkDir(filepath.Join(repo, ".git"), func(p string, d fs.DirEntry, err error) error {
			if err == nil {
				_ = os.Chmod(p, 0o700)
			}
			return nil
		})
	})
	parent := filepath.Dir(repo)

	// --- 1. OutputPath escaping the repository is rejected, nothing written. ---
	escapeOut := filepath.Join(parent, "intentguard-escape.txt")
	_ = os.Remove(escapeOut)
	t.Cleanup(func() { _ = os.Remove(escapeOut) })

	err := runProbe(context.Background(), repo, config.ProbeConfig{
		Name:       "escape-output",
		Command:    "echo should-not-run",
		OutputPath: "../intentguard-escape.txt",
	})
	if err == nil {
		t.Fatalf("runProbe with OutputPath %q: expected an error, got nil", "../intentguard-escape.txt")
	}
	if !strings.Contains(err.Error(), "escapes repository") {
		t.Errorf("runProbe OutputPath escape error = %v, want it to report an escaping path", err)
	}
	if _, statErr := os.Stat(escapeOut); !os.IsNotExist(statErr) {
		t.Errorf("expected no file at %q after rejected probe, stat error = %v", escapeOut, statErr)
	}

	// --- 2. Dir escaping the repository is rejected before the command runs. ---
	outsideDir := filepath.Join(parent, "intentguard-outside")
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatalf("MkdirAll(%q): %v", outsideDir, err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(outsideDir) })

	marker := filepath.Join(outsideDir, "marker.txt")
	writeTestFile(t, marker, "untouched")

	err = runProbe(context.Background(), repo, config.ProbeConfig{
		Name:    "escape-dir",
		Command: "echo should-not-run",
		Dir:     "../intentguard-outside",
	})
	if err == nil {
		t.Fatalf("runProbe with Dir %q: expected an error, got nil", "../intentguard-outside")
	}
	if !strings.Contains(err.Error(), "escapes repository") {
		t.Errorf("runProbe Dir escape error = %v, want it to report an escaping path", err)
	}
	if got := readTestFile(t, marker); got != "untouched" {
		t.Errorf("marker file = %q, want %q (probe must not execute outside repoRoot)", got, "untouched")
	}

	// --- 3. Collect refuses probes whose output_path targets a protected path. ---
	protectedCfg := &config.Config{
		Version: 1,
		ProtectedPaths: []string{
			"intents/INV-001.md",
			"intents",
			"intents/**",
		},
		Evidence: config.EvidenceConfig{
			Probes: []config.ProbeConfig{
				{
					Name:       "clobber-intent",
					Command:    "echo tampered",
					OutputPath: "intents/INV-001.md",
				},
			},
		},
	}

	_, err = Collect(context.Background(), repo, protectedCfg, true)
	if err == nil {
		t.Fatalf("Collect with protected probe output_path: expected an error, got nil")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "protected") {
		t.Errorf("Collect error = %v, want it to mention a protected path", err)
	}
	if _, statErr := os.Stat(filepath.Join(repo, "intents", "INV-001.md")); !os.IsNotExist(statErr) {
		t.Errorf("expected no file at %q, stat error = %v",
			filepath.Join(repo, "intents", "INV-001.md"), statErr)
	}

	// --- 4. A failing probe must not clobber an existing output artifact. ---
	outPath := filepath.Join(repo, "artifacts", "out.txt")
	writeTestFile(t, outPath, "sentinel")

	failing := config.ProbeConfig{
		Name:       "failing",
		Command:    "exit 1", // understood by sh on Unix and cmd.exe on Windows
		OutputPath: "artifacts/out.txt",
	}

	err = RunProbes(context.Background(), repo, []config.ProbeConfig{failing})
	if err == nil {
		t.Fatalf("RunProbes with a failing probe: expected an error, got nil")
	}
	if !strings.Contains(err.Error(), failing.Name) {
		t.Errorf("RunProbes error = %v, want it to reference probe %q", err, failing.Name)
	}
	if got := readTestFile(t, outPath); got != "sentinel" {
		t.Errorf("artifacts/out.txt = %q after a failed probe, want %q (failed probes must not clobber output)",
			got, "sentinel")
	}
}

// TestDecodeTestFileRejectsCorruptTrailingNDJSON ensures that a well-formed
// leading JSON value followed by a corrupt trailing line is reported as an
// error instead of being silently truncated.
func TestDecodeTestFileRejectsCorruptTrailingNDJSON(t *testing.T) {
	value, err := decodeTestFile([]byte("{\"ok\":1}\n{bad json"))
	if err == nil {
		t.Fatalf("decodeTestFile with corrupt trailing NDJSON: expected an error, got nil (value: %#v)", value)
	}
	if !strings.Contains(err.Error(), "NDJSON") && !strings.Contains(strings.ToLower(err.Error()), "decod") {
		t.Errorf("decodeTestFile error = %v, want it to describe a decoding failure", err)
	}
}