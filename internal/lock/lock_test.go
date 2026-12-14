package lock

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/rserva/intentguard/internal/config"
)

// writeFile is a test helper that creates parent directories as needed and
// writes content to path.
func writeFile(t *testing.T, path, content string) {
	t.Helper()

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// sortedKeys returns the map keys in lexical order for deterministic failure
// messages.
func sortedKeys(m map[string]FileEntry) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// TestSealExcludesLockfileAndVerifiesClean seals a repository, asserts the
// lockfile never records itself, asserts the serialized lockfile ends with a
// single trailing newline, and asserts an immediate Verify is clean.
func TestSealExcludesLockfileAndVerifiesClean(t *testing.T) {
	lockfiles := []string{
		"intent.lock.json",
		"./intent.lock.json",
		"Intent.Lock.JSON",
	}

	for _, lockfile := range lockfiles {
		lockfile := lockfile
		name := strings.ReplaceAll(strings.TrimPrefix(lockfile, "./"), "/", "_")
		if name == "" {
			name = "root"
		}

		t.Run(name, func(t *testing.T) {
			repo := t.TempDir()

			const intentPath = "intents/INV-001.md"
			writeFile(t, filepath.Join(repo, filepath.FromSlash(intentPath)), "# INV-001\n\nSealed intent.\n")

			cfg := config.Default()
			cfg.Lockfile = lockfile

			lf, err := Seal(repo, cfg, "alice", "init")
			if err != nil {
				t.Fatalf("Seal(repo, lockfile=%q): %v", lockfile, err)
			}
			if lf == nil {
				t.Fatalf("Seal(repo, lockfile=%q) returned a nil lockfile", lockfile)
			}

			if lf.Version != 1 {
				t.Errorf("lockfile Version = %d, want 1", lf.Version)
			}
			if lf.UpdatedBy != "alice" {
				t.Errorf("lockfile UpdatedBy = %q, want %q", lf.UpdatedBy, "alice")
			}
			if lf.Reason != "init" {
				t.Errorf("lockfile Reason = %q, want %q", lf.Reason, "init")
			}
			if lf.UpdatedAt == "" {
				t.Errorf("lockfile UpdatedAt is empty")
			}

			// The lockfile must not be listed under its configured path.
			if _, ok := lf.Files[cfg.Lockfile]; ok {
				t.Errorf("lockfile %q lists itself under its configured path", cfg.Lockfile)
			}

			// Nor under any normalized / case-variant spelling of it.
			base := strings.TrimPrefix(filepath.ToSlash(cfg.Lockfile), "./")
			for rel := range lf.Files {
				norm := strings.TrimPrefix(filepath.ToSlash(rel), "./")
				if strings.EqualFold(norm, base) {
					t.Errorf("lockfile %q leaked into Files as %q", cfg.Lockfile, rel)
				}
			}

			// The protected intent must be present.
			if _, ok := lf.Files[intentPath]; !ok {
				t.Errorf("expected %q in lockfile Files, got %v", intentPath, sortedKeys(lf.Files))
			}

			// The lockfile must exist on disk and end with exactly one newline.
			onDisk := filepath.Join(repo, filepath.FromSlash(cfg.Lockfile))
			data, err := os.ReadFile(onDisk)
			if err != nil {
				t.Fatalf("reading lockfile %s: %v", onDisk, err)
			}
			if len(data) == 0 {
				t.Fatalf("lockfile %s is empty", onDisk)
			}
			if data[len(data)-1] != '\n' {
				t.Errorf("lockfile must end with a newline; last byte is %q", data[len(data)-1])
			}
			if len(data) > 1 && data[len(data)-2] == '\n' {
				t.Errorf("lockfile ends with more than one newline")
			}

			// An immediate verify must be clean.
			diff, err := Verify(repo, cfg)
			if err != nil {
				t.Fatalf("Verify(repo, lockfile=%q): %v", lockfile, err)
			}
			if diff.MissingLock {
				t.Errorf("Verify reported MissingLock immediately after Seal")
			}
			if !diff.IsClean() {
				t.Errorf("expected clean diff after Seal, got %+v", diff)
			}

			// Seal requires a non-empty approver.
			if _, err := Seal(repo, cfg, "", "init"); err == nil {
				t.Errorf("Seal with empty approver: expected error, got nil")
			}
		})
	}
}

// TestComputeProtectedFilesAllowsInRepoSymlinkRejectsEscape verifies that a
// symlink resolving inside the repository is hashed like its target, while a
// symlink resolving outside the repository is rejected.
func TestComputeProtectedFilesAllowsInRepoSymlinkRejectsEscape(t *testing.T) {
	repo := t.TempDir()

	const content = "# real\n\nsymlink target\n"
	writeFile(t, filepath.Join(repo, "intents", "real.md"), content)

	cfg := config.Default()

	alias := filepath.Join(repo, "intents", "alias.md")
	if err := os.Symlink("real.md", alias); err != nil {
		t.Skipf("symlinks unavailable on this platform: %v", err)
	}

	files, err := ComputeProtectedFiles(repo, cfg)
	if err != nil {
		t.Fatalf("ComputeProtectedFiles with in-repo symlink: %v", err)
	}

	realEntry, ok := files["intents/real.md"]
	if !ok {
		t.Fatalf("intents/real.md missing from %v", sortedKeys(files))
	}
	aliasEntry, ok := files["intents/alias.md"]
	if !ok {
		t.Fatalf("intents/alias.md missing from %v", sortedKeys(files))
	}

	sum := sha256.Sum256([]byte(content))
	wantHash := hex.EncodeToString(sum[:])

	for _, tc := range []struct {
		name  string
		entry FileEntry
	}{
		{"intents/real.md", realEntry},
		{"intents/alias.md", aliasEntry},
	} {
		if tc.entry.SHA256 != wantHash {
			t.Errorf("%s: SHA256 = %q, want %q", tc.name, tc.entry.SHA256, wantHash)
		}
		if tc.entry.Size != int64(len(content)) {
			t.Errorf("%s: Size = %d, want %d", tc.name, tc.entry.Size, len(content))
		}
	}

	// Now add a symlink that escapes the repository.
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "secret.md")
	writeFile(t, outsideFile, "outside the repository\n")

	if err := os.Symlink(outsideFile, filepath.Join(repo, "intents", "outside.md")); err != nil {
		t.Skipf("symlinks unavailable on this platform: %v", err)
	}

	_, err = ComputeProtectedFiles(repo, cfg)
	if err == nil {
		t.Fatalf("expected an error for an escaping symlink, got nil")
	}
	if !strings.Contains(err.Error(), "escapes repository") {
		t.Fatalf("error = %v, want it to mention %q", err, "escapes repository")
	}
}