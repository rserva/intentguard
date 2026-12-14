package lock

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/rserva/intentguard/internal/config"
)

// FileEntry represents a single file tracked in the lockfile.
type FileEntry struct {
	SHA256 string `json:"sha256"`
	Kind   string `json:"kind"`
	Size   int64  `json:"size"`
}

// Lockfile is the on-disk representation of intent.lock.json.
type Lockfile struct {
	Version   int                  `json:"version"`
	UpdatedAt string               `json:"updated_at"`
	UpdatedBy string               `json:"updated_by"`
	Reason    string               `json:"reason"`
	Files     map[string]FileEntry `json:"files"`
}

// LockDiff describes the difference between the lockfile and the current
// on-disk state of protected files.
type LockDiff struct {
	Modified    []string `json:"modified"`
	Added       []string `json:"added"`
	Removed     []string `json:"removed"`
	MissingLock bool     `json:"missing_lock"`
}

// IsClean returns true when the lockfile exists and there are no differences
// between the lockfile entries and the current disk state.
func (d LockDiff) IsClean() bool {
	return !d.MissingLock && len(d.Modified) == 0 && len(d.Added) == 0 && len(d.Removed) == 0
}

// skipDirs are directory names that are never walked during protected-file
// computation.
var skipDirs = map[string]bool{
	".git":         true,
	"vendor":       true,
	"bin":          true,
	"node_modules": true,
	".intentguard": true,
}

// ComputeProtectedFiles walks repoRoot, identifies every file that matches
// the configured protected-path patterns, and returns a map of
// repo-relative (forward-slash) paths to their FileEntry. The lockfile
// itself is excluded to avoid self-hash cycles.
func ComputeProtectedFiles(repoRoot string, cfg *config.Config) (map[string]FileEntry, error) {
	files := make(map[string]FileEntry)

	absRepo, err := filepath.Abs(repoRoot)
	if err != nil {
		absRepo = repoRoot
	}

	resolvedRepo, err := filepath.EvalSymlinks(absRepo)
	if err != nil {
		resolvedRepo = absRepo
	}

	lockRel, lockOK := config.NormalizeRelPath(repoRoot, cfg.Lockfile)

	err = filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}

		relPath, ok := config.NormalizeRelPath(repoRoot, path)
		if !ok {
			return nil
		}

		// Exclude the lockfile itself to prevent self-hash cycles.
		if relPath == cfg.Lockfile || (lockOK && (relPath == lockRel || (runtime.GOOS == "windows" && strings.EqualFold(relPath, lockRel)))) {
			return nil
		}

		protected, _ := cfg.IsProtectedPath(repoRoot, relPath)
		if !protected {
			return nil
		}

		if d.Type()&fs.ModeSymlink != 0 {
			resolved, err := filepath.EvalSymlinks(path)
			if err != nil {
				return fmt.Errorf("resolving symlink %s: %w", relPath, err)
			}
			if _, ok := config.NormalizeRelPath(resolvedRepo, resolved); !ok {
				return fmt.Errorf("protected symlink %s escapes repository (%s)", relPath, resolved)
			}
		}

		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read %s: %w", path, err)
		}

		hash := sha256.Sum256(data)

		files[relPath] = FileEntry{
			SHA256: hex.EncodeToString(hash[:]),
			Kind:   inferKind(relPath),
			Size:   int64(len(data)),
		}

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walking repo: %w", err)
	}

	return files, nil
}

// inferKind classifies a protected file into a semantic category based on
// its repo-relative path.
func inferKind(relPath string) string {
	lower := strings.ToLower(relPath)

	switch {
	case strings.HasPrefix(lower, "intents/"):
		return "intent"
	case strings.HasPrefix(lower, "policies/"):
		return "policy"
	case strings.HasPrefix(lower, ".agents/hooks"):
		return "hook"
	case strings.HasPrefix(lower, ".agents/rules/"):
		return "rule"
	case strings.HasSuffix(lower, ".yaml"),
		strings.HasSuffix(lower, ".yml"),
		strings.HasSuffix(lower, ".json"),
		strings.HasSuffix(lower, ".toml"):
		return "config"
	default:
		return "protected"
	}
}

// Load reads and parses the lockfile at <repoRoot>/<cfg.Lockfile>.
func Load(repoRoot string, cfg *config.Config) (*Lockfile, error) {
	path := filepath.Join(repoRoot, cfg.Lockfile)

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("lockfile not found: %s", path)
		}
		return nil, fmt.Errorf("reading lockfile %s: %w", path, err)
	}

	var lf Lockfile
	if err := json.Unmarshal(data, &lf); err != nil {
		return nil, fmt.Errorf("parsing lockfile %s: %w", path, err)
	}

	return &lf, nil
}

// Verify compares the current on-disk protected files against the lockfile
// and returns a LockDiff describing any discrepancies. If the lockfile does
// not exist, LockDiff.MissingLock is set to true and no error is returned.
func Verify(repoRoot string, cfg *config.Config) (LockDiff, error) {
	lockPath := filepath.Join(repoRoot, cfg.Lockfile)

	if _, err := os.Stat(lockPath); os.IsNotExist(err) {
		return LockDiff{MissingLock: true}, nil
	}

	lf, err := Load(repoRoot, cfg)
	if err != nil {
		return LockDiff{}, err
	}

	current, err := ComputeProtectedFiles(repoRoot, cfg)
	if err != nil {
		return LockDiff{}, err
	}

	diff := LockDiff{}

	// Detect modified and added files.
	for relPath, entry := range current {
		locked, exists := lf.Files[relPath]
		if !exists {
			diff.Added = append(diff.Added, relPath)
			continue
		}
		if locked.SHA256 != entry.SHA256 {
			diff.Modified = append(diff.Modified, relPath)
		}
	}

	// Detect removed files (present in lockfile but no longer on disk).
	for relPath := range lf.Files {
		if _, exists := current[relPath]; !exists {
			diff.Removed = append(diff.Removed, relPath)
		}
	}

	sort.Strings(diff.Modified)
	sort.Strings(diff.Added)
	sort.Strings(diff.Removed)

	return diff, nil
}

// Seal computes the current set of protected files, writes the lockfile to
// disk, and appends a lock_seal audit event. The approver parameter must be
// non-empty.
func Seal(repoRoot string, cfg *config.Config, approver, reason string) (*Lockfile, error) {
	if approver == "" {
		return nil, fmt.Errorf("approver is required")
	}

	files, err := ComputeProtectedFiles(repoRoot, cfg)
	if err != nil {
		return nil, err
	}

	lf := &Lockfile{
		Version:   1,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
		UpdatedBy: approver,
		Reason:    reason,
		Files:     files,
	}

	data, err := json.MarshalIndent(lf, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshaling lockfile: %w", err)
	}

	data = append(data, '\n')

	lockPath := filepath.Join(repoRoot, cfg.Lockfile)

	// Ensure the parent directory exists.
	if dir := filepath.Dir(lockPath); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("creating lockfile directory: %w", err)
		}
	}

	if err := os.WriteFile(lockPath, data, 0o644); err != nil {
		return nil, fmt.Errorf("writing lockfile %s: %w", lockPath, err)
	}

	// Append audit event.
	event := map[string]any{
		"timestamp":  lf.UpdatedAt,
		"action":     "lock_seal",
		"actor":      approver,
		"reason":     reason,
		"file_count": len(files),
	}
	if err := AppendAuditEvent(repoRoot, cfg.AuditLog, event); err != nil {
		return nil, fmt.Errorf("appending audit event: %w", err)
	}

	return lf, nil
}

// AppendAuditEvent appends a single JSON line to the audit log at
// <repoRoot>/<auditLogPath>. The parent directory is created if it does not
// exist. This function is exported so that the escalate package can reuse it.
func AppendAuditEvent(repoRoot, auditLogPath string, event map[string]any) error {
	absPath := filepath.Join(repoRoot, auditLogPath)

	dir := filepath.Dir(absPath)
	if dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("creating audit log directory %s: %w", dir, err)
		}
	}

	data, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("marshaling audit event: %w", err)
	}

	f, err := os.OpenFile(absPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("opening audit log %s: %w", absPath, err)
	}
	defer f.Close()

	if _, err := f.Write(append(data, '\n')); err != nil {
		return fmt.Errorf("writing audit event to %s: %w", absPath, err)
	}

	return nil
}