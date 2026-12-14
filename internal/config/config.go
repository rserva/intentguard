package config

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config is the top-level IntentGuard configuration loaded from intentguard.yaml.
type Config struct {
	Version        int                 `yaml:"version"`
	ProtectedPaths []string            `yaml:"protected_paths"`
	IntentsDir     string              `yaml:"intents_dir"`
	Lockfile       string              `yaml:"lockfile"`
	ProposalsDir   string              `yaml:"proposals_dir"`
	AuditLog       string              `yaml:"audit_log"`
	Hook           HookConfig          `yaml:"hook"`
	Evidence       EvidenceConfig      `yaml:"evidence"`
	AgentReviewer  AgentReviewerConfig `yaml:"agent_reviewer"`
}

// HookConfig controls pre-tool-use hook behavior.
type HookConfig struct {
	Mode string `yaml:"mode"` // "deny" or "force_ask"
}

// EvidenceConfig describes how evidence is gathered for verification.
type EvidenceConfig struct {
	Probes          []ProbeConfig `yaml:"probes"`
	RuntimeGlobs    []string      `yaml:"runtime_globs"`
	TestGlobs       []string      `yaml:"test_globs"`
	RepoConfigGlobs []string      `yaml:"repo_config_globs"`
}

// ProbeConfig describes a single evidence probe command.
type ProbeConfig struct {
	Name       string `yaml:"name"`
	Command    string `yaml:"command"`
	Dir        string `yaml:"dir"`
	OutputPath string `yaml:"output_path"`
}

// AgentReviewerConfig configures the agent reviewer backend.
type AgentReviewerConfig struct {
	Backend        string `yaml:"backend"` // "mock" | "openai-compat" | "command"
	Endpoint       string `yaml:"endpoint"`
	Model          string `yaml:"model"`
	APIKeyEnv      string `yaml:"api_key_env"`
	Command        string `yaml:"command"`
	TimeoutSeconds int    `yaml:"timeout_seconds"`
}

// Default returns a Config populated with sensible defaults.
func Default() *Config {
	return &Config{
		Version: 1,
		ProtectedPaths: []string{
			"intents/**",
			"policies/**",
			"intentguard.yaml",
			"intent.lock.json",
			".agents/hooks.json",
			".agents/rules/intentguard.md",
		},
		IntentsDir:   "intents",
		Lockfile:     "intent.lock.json",
		ProposalsDir: ".intentguard/proposals",
		AuditLog:     ".intentguard/audit.jsonl",
		Hook:         HookConfig{Mode: "deny"},
		AgentReviewer: AgentReviewerConfig{
			Backend:        "mock",
			TimeoutSeconds: 30,
		},
	}
}

// Load reads <repoRoot>/intentguard.yaml and merges it onto Default().
// If the file does not exist, Default() is returned with no error.
func Load(repoRoot string) (*Config, error) {
	cfg := Default()

	path := filepath.Join(repoRoot, "intentguard.yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}

	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}

	// Validate hook mode.
	switch cfg.Hook.Mode {
	case "deny", "force_ask":
		// valid
	default:
		return nil, fmt.Errorf("%s: invalid hook mode %q: must be \"deny\" or \"force_ask\"", path, cfg.Hook.Mode)
	}

	// Validate schema version.
	if cfg.Version <= 0 {
		return nil, fmt.Errorf("%s: version must be >= 1", path)
	}

	// Validate required repo-relative paths.
	for _, field := range []struct {
		name string
		val  string
	}{
		{"intents_dir", cfg.IntentsDir},
		{"lockfile", cfg.Lockfile},
		{"proposals_dir", cfg.ProposalsDir},
		{"audit_log", cfg.AuditLog},
	} {
		if strings.TrimSpace(field.val) == "" {
			return nil, fmt.Errorf("%s: %s must not be empty", path, field.name)
		}
		rel, ok := NormalizeRelPath(repoRoot, field.val)
		if !ok || rel == "" || rel == "." {
			return nil, fmt.Errorf("%s: %s must be a path inside the repository: %q", path, field.name, field.val)
		}
	}

	// Validate agent reviewer backend.
	switch cfg.AgentReviewer.Backend {
	case "", "mock", "openai-compat", "command":
		// valid
	default:
		return nil, fmt.Errorf("%s: invalid agent_reviewer.backend %q: must be \"\", \"mock\", \"openai-compat\" or \"command\"", path, cfg.AgentReviewer.Backend)
	}

	return cfg, nil
}

// FindRepoRoot walks up from startDir looking for intentguard.yaml,
// preferring it over .git. Returns the first directory that contains
// either marker, or an error if neither is found.
func FindRepoRoot(startDir string) (string, error) {
	dir, err := filepath.Abs(startDir)
	if err != nil {
		return "", fmt.Errorf("resolving start dir: %w", err)
	}

	for {
		if _, err := os.Stat(filepath.Join(dir, "intentguard.yaml")); err == nil {
			return dir, nil
		}
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			return dir, nil
		}

		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}

	return "", fmt.Errorf("no intentguard.yaml or .git found starting from %s", startDir)
}

// NormalizeRelPath converts targetPath to a repo-relative path with forward
// slashes. The boolean return is true when the result is inside repoRoot
// (or equal to "."), and false when the path escapes the repository.
func NormalizeRelPath(repoRoot, targetPath string) (string, bool) {
	if absRoot, err := filepath.Abs(repoRoot); err == nil {
		repoRoot = absRoot
	} else {
		repoRoot = filepath.Clean(repoRoot)
	}

	var abs string
	if filepath.IsAbs(targetPath) {
		abs = filepath.Clean(targetPath)
	} else {
		abs = filepath.Clean(filepath.Join(repoRoot, targetPath))
	}

	if rel, ok := relWithinRoot(repoRoot, abs); ok {
		return rel, true
	}

	// Fall back to symlink-aware resolution, but only for absolute paths.
	if filepath.IsAbs(targetPath) {
		if resolvedRoot, ok := resolveExistingPrefix(repoRoot); ok {
			if resolvedAbs, ok := resolveExistingPrefix(abs); ok {
				return relWithinRoot(resolvedRoot, resolvedAbs)
			}
		}
	}

	return "", false
}

// relWithinRoot returns the slash-separated path of abs relative to root,
// reporting false when abs escapes root.
func relWithinRoot(root, abs string) (string, bool) {
	rel, err := filepath.Rel(root, abs)
	if err != nil {
		return "", false
	}

	rel = filepath.ToSlash(rel)
	rel = strings.TrimPrefix(rel, "./")

	// Reject paths that escape the repository root.
	if rel == ".." || strings.HasPrefix(rel, "../") || filepath.IsAbs(rel) {
		return "", false
	}

	return rel, true
}

// resolveExistingPrefix walks up from path until it reaches an existing
// ancestor, resolves symlinks there, and re-appends the missing segments.
func resolveExistingPrefix(path string) (string, bool) {
	cur := filepath.Clean(path)

	var missing []string
	for {
		if _, err := os.Lstat(cur); err == nil {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", false
		}
		missing = append(missing, filepath.Base(cur))
		cur = parent
	}

	resolved, err := filepath.EvalSymlinks(cur)
	if err != nil {
		return "", false
	}

	for i := len(missing) - 1; i >= 0; i-- {
		resolved = filepath.Join(resolved, missing[i])
	}

	return resolved, true
}

// MatchGlob reports whether relPath matches the glob pattern.
// Supports ** (zero or more path segments), * (single-segment wildcard),
// and ? (single character). Case sensitivity depends on the host OS.
func MatchGlob(pattern, relPath string) bool {
	return MatchGlobWithGOOS(pattern, relPath, runtime.GOOS)
}

// MatchGlobWithGOOS is like MatchGlob but accepts an explicit GOOS value
// so that unit tests can verify Windows case-insensitivity and POSIX
// case-sensitivity deterministically.
func MatchGlobWithGOOS(pattern, relPath, goos string) bool {
	if pattern == "" {
		return false
	}
	if goos == "windows" {
		pattern = strings.ToLower(pattern)
		relPath = strings.ToLower(relPath)
		// Windows paths may use backslashes; POSIX filenames may not.
		relPath = strings.ReplaceAll(relPath, "\\", "/")
	}

	// Normalize patterns on every OS so Windows-authored globs still match.
	pattern = strings.ReplaceAll(pattern, "\\", "/")

	pattern = strings.TrimPrefix(pattern, "./")
	relPath = strings.TrimPrefix(relPath, "./")

	patternSegs := strings.Split(pattern, "/")
	pathSegs := strings.Split(relPath, "/")

	return matchSegments(patternSegs, pathSegs)
}

// matchSegments performs recursive glob matching over path segments.
func matchSegments(pattern, path []string) bool {
	if len(pattern) == 0 {
		return len(path) == 0
	}

	// Collapse consecutive "**" segments to avoid exponential backtracking.
	if pattern[0] == "**" {
		for len(pattern) > 1 && pattern[1] == "**" {
			pattern = pattern[1:]
		}
	}

	// ** matches zero or more path segments.
	if pattern[0] == "**" {
		for i := 0; i <= len(path); i++ {
			if matchSegments(pattern[1:], path[i:]) {
				return true
			}
		}
		return false
	}

	if len(path) == 0 {
		return false
	}

	if !matchSegment(pattern[0], path[0]) {
		return false
	}

	return matchSegments(pattern[1:], path[1:])
}

// matchSegment matches a single path segment against a pattern that may
// contain * (any sequence of characters) and ? (any single character).
// It does not cross path separators.
func matchSegment(pattern, s string) bool {
	var starIdx, matchIdx = -1, 0
	var p, i = 0, 0

	for i < len(s) {
		if p < len(pattern) && (pattern[p] == '?' || pattern[p] == s[i]) {
			p++
			i++
		} else if p < len(pattern) && pattern[p] == '*' {
			starIdx = p
			matchIdx = i
			p++
		} else if starIdx != -1 {
			p = starIdx + 1
			matchIdx++
			i = matchIdx
		} else {
			return false
		}
	}

	// Trailing * in the pattern can match the empty string.
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}

	return p == len(pattern)
}

// IsProtectedPath reports whether targetPath (relative to repoRoot) matches
// any of the configured protected path patterns, the lockfile, or
// intentguard.yaml itself. It returns (true, matchedPattern) on a match.
func (c *Config) IsProtectedPath(repoRoot, targetPath string) (bool, string) {
	rel, ok := NormalizeRelPath(repoRoot, targetPath)
	if !ok {
		return false, ""
	}

	// Build the full set of patterns to check, including explicit additions.
	patterns := make([]string, 0, len(c.ProtectedPaths)+2)
	patterns = append(patterns, c.ProtectedPaths...)
	patterns = append(patterns, c.Lockfile)
	patterns = append(patterns, "intentguard.yaml")

	for _, p := range patterns {
		if MatchGlob(p, rel) {
			return true, p
		}
	}

	return false, ""
}