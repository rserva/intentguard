package evidence

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/rserva/intentguard/internal/config"
)

// EvidenceBundle holds collected evidence for verification.
type EvidenceBundle struct {
	Runtime map[string]any `json:"runtime"`
	Tests   map[string]any `json:"tests"`
	Repo    map[string]any `json:"repo"`
}

// skipDirs are directory names skipped during repository walks.
var skipDirs = map[string]bool{
	".git":         true,
	"vendor":       true,
	"bin":          true,
	".intentguard": true,
	"node_modules": true,
}

// RunProbes executes each configured probe command inside the repository.
// On Unix the command is run via "sh -c"; on Windows via "cmd /c".
// If a probe specifies OutputPath, the standard output is written there.
func RunProbes(ctx context.Context, repoRoot string, probes []config.ProbeConfig) error {
	for _, probe := range probes {
		if err := runProbe(ctx, repoRoot, probe); err != nil {
			return fmt.Errorf("probe %q: %w", probe.Name, err)
		}
	}
	return nil
}

func runProbe(ctx context.Context, repoRoot string, probe config.ProbeConfig) error {
	dir := repoRoot
	if probe.Dir != "" {
		relDir, ok := config.NormalizeRelPath(repoRoot, probe.Dir)
		if !ok {
			return fmt.Errorf("probe dir %q escapes repository", probe.Dir)
		}
		dir = filepath.Join(repoRoot, filepath.FromSlash(relDir))
	}

	var outPath string
	if probe.OutputPath != "" {
		relOut, ok := config.NormalizeRelPath(repoRoot, probe.OutputPath)
		if !ok || relOut == "" || relOut == "." {
			return fmt.Errorf("probe output_path %q escapes repository", probe.OutputPath)
		}
		outPath = filepath.Join(repoRoot, filepath.FromSlash(relOut))
	}

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(ctx, "cmd", "/c", probe.Command)
	} else {
		cmd = exec.CommandContext(ctx, "sh", "-c", probe.Command)
	}
	cmd.Dir = dir

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()

	output := stdout.String()
	if stderr.Len() > 0 {
		if output != "" {
			output += "\n"
		}
		output += stderr.String()
	}

	if err != nil {
		return fmt.Errorf("command failed: %w (output: %s)", err, output)
	}

	if outPath != "" {
		if mkErr := os.MkdirAll(filepath.Dir(outPath), 0o755); mkErr != nil {
			return fmt.Errorf("creating output directory: %w", mkErr)
		}
		if writeErr := os.WriteFile(outPath, stdout.Bytes(), 0o644); writeErr != nil {
			return fmt.Errorf("writing output to %s: %w", probe.OutputPath, writeErr)
		}
	}

	return nil
}

// Collect gathers evidence from probes, runtime/test/config files, and
// repository state (file list, configs, git diff).
func Collect(ctx context.Context, repoRoot string, cfg *config.Config, runProbes bool) (*EvidenceBundle, error) {
	if runProbes && cfg != nil {
		for _, probe := range cfg.Evidence.Probes {
			if probe.OutputPath != "" {
				if protected, _ := cfg.IsProtectedPath(repoRoot, probe.OutputPath); protected {
					return nil, fmt.Errorf("probe %q output_path %q targets a protected path", probe.Name, probe.OutputPath)
				}
			}
		}
		if err := RunProbes(ctx, repoRoot, cfg.Evidence.Probes); err != nil {
			return nil, err
		}
	}

	bundle := &EvidenceBundle{
		Runtime: make(map[string]any),
		Tests:   make(map[string]any),
		Repo:    make(map[string]any),
	}

	if err := collectGlobFiles(repoRoot, cfg.Evidence.RuntimeGlobs, bundle.Runtime, false); err != nil {
		return nil, fmt.Errorf("collecting runtime evidence: %w", err)
	}

	if err := collectGlobFiles(repoRoot, cfg.Evidence.TestGlobs, bundle.Tests, true); err != nil {
		return nil, fmt.Errorf("collecting test evidence: %w", err)
	}

	files, err := collectRepoFiles(repoRoot)
	if err != nil {
		return nil, fmt.Errorf("collecting repo files: %w", err)
	}
	bundle.Repo["files"] = files

	configs, err := collectConfigFiles(repoRoot, cfg.Evidence.RepoConfigGlobs)
	if err != nil {
		return nil, fmt.Errorf("collecting repo configs: %w", err)
	}
	bundle.Repo["configs"] = configs

	diff, err := collectDiff(ctx, repoRoot)
	if err != nil {
		return nil, fmt.Errorf("collecting diff: %w", err)
	}
	bundle.Repo["diff"] = diff

	return bundle, nil
}

// collectGlobFiles finds files matching the given globs, decodes them, and
// stores them in target. Keys are filename stems (without extension) when
// unique, or normalized relative paths (without extension) on collision.
// When isTest is true, newline-delimited JSON streams are handled.
func collectGlobFiles(repoRoot string, globs []string, target map[string]any, isTest bool) error {
	files, err := findMatchingFiles(repoRoot, globs)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return nil
	}

	stemCounts := make(map[string]int)
	for _, f := range files {
		stemCounts[fileStem(f)]++
	}

	for _, f := range files {
		data, err := os.ReadFile(filepath.Join(repoRoot, f))
		if err != nil {
			return fmt.Errorf("reading %s: %w", f, err)
		}

		var value any
		if isTest {
			value, err = decodeTestFile(data)
		} else {
			value, err = decodeDataFile(data)
		}
		if err != nil {
			return fmt.Errorf("decoding %s: %w", f, err)
		}

		stem := fileStem(f)
		key := stem
		if stemCounts[stem] > 1 {
			key = relPathNoExt(f)
		}
		target[key] = value
	}

	return nil
}

// collectConfigFiles finds files matching the given globs, decodes them, and
// stores them in a map keyed by normalized repo-relative slash path.
func collectConfigFiles(repoRoot string, globs []string) (map[string]any, error) {
	files, err := findMatchingFiles(repoRoot, globs)
	if err != nil {
		return nil, err
	}

	result := make(map[string]any)
	for _, f := range files {
		data, err := os.ReadFile(filepath.Join(repoRoot, f))
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", f, err)
		}

		value, err := decodeDataFile(data)
		if err != nil {
			return nil, fmt.Errorf("decoding %s: %w", f, err)
		}
		result[f] = value
	}

	return result, nil
}

// findMatchingFiles walks the repository and returns sorted relative paths
// (forward slashes) of files matching any of the given globs.
func findMatchingFiles(repoRoot string, globs []string) ([]string, error) {
	if len(globs) == 0 {
		return nil, nil
	}

	var files []string
	err := filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipDirs[filepath.Base(path)] {
				return fs.SkipDir
			}
			return nil
		}

		rel, err := filepath.Rel(repoRoot, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		rel = strings.TrimPrefix(rel, "./")

		for _, g := range globs {
			if config.MatchGlob(g, rel) {
				files = append(files, rel)
				break
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Strings(files)
	return files, nil
}

// collectRepoFiles returns a sorted list of all repository-relative file
// paths (forward slashes), skipping common non-source directories.
func collectRepoFiles(repoRoot string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipDirs[filepath.Base(path)] {
				return fs.SkipDir
			}
			return nil
		}

		rel, err := filepath.Rel(repoRoot, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		rel = strings.TrimPrefix(rel, "./")
		files = append(files, rel)
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Strings(files)
	return files, nil
}

// collectDiff gathers git status and diff information. Returns an empty
// structure when the repository is not a git repo or git is unavailable.
func collectDiff(ctx context.Context, repoRoot string) (map[string]any, error) {
	diff := map[string]any{
		"changed_files":  []string{},
		"staged_files":   []string{},
		"unstaged_files": []string{},
		"patch":          "",
	}

	gitDir := filepath.Join(repoRoot, ".git")
	if _, err := os.Stat(gitDir); err != nil {
		return diff, nil
	}

	stdout, err := runGitCommand(ctx, repoRoot, "status", "--porcelain")
	if err != nil {
		diff["error"] = err.Error()
		return diff, nil
	}

	var changedFiles, stagedFiles, unstagedFiles []string
	lines := strings.Split(strings.TrimRight(stdout, "\r\n"), "\n")
	for _, line := range lines {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if len(line) < 4 {
			continue
		}

		x := line[0]
		y := line[1]
		file := strings.TrimSpace(line[3:])

		if idx := strings.Index(file, " -> "); idx >= 0 {
			file = file[idx+4:]
		}
		if strings.HasPrefix(file, `"`) && strings.HasSuffix(file, `"`) {
			if unquoted, uerr := strconv.Unquote(file); uerr == nil {
				file = unquoted
			}
		}

		changedFiles = append(changedFiles, file)
		if x != ' ' && x != '?' {
			stagedFiles = append(stagedFiles, file)
		}
		if y != ' ' && y != '?' {
			unstagedFiles = append(unstagedFiles, file)
		}
	}

	diff["changed_files"] = changedFiles
	diff["staged_files"] = stagedFiles
	diff["unstaged_files"] = unstagedFiles

	var gitErrors []string
	unstagedPatch, err := runGitCommand(ctx, repoRoot, "diff")
	if err != nil {
		gitErrors = append(gitErrors, err.Error())
	}
	stagedPatch, err := runGitCommand(ctx, repoRoot, "diff", "--cached")
	if err != nil {
		gitErrors = append(gitErrors, err.Error())
	}
	if len(gitErrors) > 0 {
		diff["error"] = strings.Join(gitErrors, "; ")
	}

	var patch strings.Builder
	if stagedPatch != "" {
		patch.WriteString(stagedPatch)
	}
	if unstagedPatch != "" {
		if patch.Len() > 0 {
			patch.WriteString("\n")
		}
		patch.WriteString(unstagedPatch)
	}
	diff["patch"] = patch.String()

	return diff, nil
}

func runGitCommand(ctx context.Context, repoRoot string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = repoRoot

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, stderr.String())
	}
	return stdout.String(), nil
}

// DecodeJSONBytes decodes a single JSON value using json.Number for
// precise numeric handling.
func DecodeJSONBytes(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

// NormalizeValue recursively converts json.Number values to int64 or
// float64, map[any]any (from yaml.v3) to map[string]any, and normalizes
// nested slices and maps. Structs are handled via JSON roundtrip.
func NormalizeValue(v any) any {
	switch val := v.(type) {
	case nil:
		return nil
	case json.Number:
		if i, err := val.Int64(); err == nil {
			return i
		}
		f, _ := val.Float64()
		return f
	case map[any]any:
		result := make(map[string]any, len(val))
		for k, v := range val {
			result[fmt.Sprintf("%v", k)] = NormalizeValue(v)
		}
		return result
	case map[string]any:
		result := make(map[string]any, len(val))
		for k, v := range val {
			result[k] = NormalizeValue(v)
		}
		return result
	case []any:
		result := make([]any, len(val))
		for i, v := range val {
			result[i] = NormalizeValue(v)
		}
		return result
	case []string:
		return val
	case string:
		return val
	case int:
		return val
	case int64:
		return val
	case float64:
		return val
	case bool:
		return val
	default:
		data, err := json.Marshal(val)
		if err != nil {
			return val
		}
		var result any
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		if err := dec.Decode(&result); err != nil {
			return val
		}
		return NormalizeValue(result)
	}
}

// ToMap returns the bundle as a map with all values normalized.
func (b *EvidenceBundle) ToMap() map[string]any {
	return map[string]any{
		"runtime": NormalizeValue(b.Runtime),
		"tests":   NormalizeValue(b.Tests),
		"repo":    NormalizeValue(b.Repo),
	}
}

// decodeDataFile attempts JSON decoding first (with UseNumber), then
// falls back to YAML.
func decodeDataFile(data []byte) (any, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, nil
	}

	if v, err := DecodeJSONBytes(data); err == nil {
		return NormalizeValue(v), nil
	}

	var v any
	if err := yaml.Unmarshal(data, &v); err != nil {
		return nil, fmt.Errorf("decoding as JSON or YAML: %w", err)
	}
	return NormalizeValue(v), nil
}

// decodeTestFile handles single JSON values, newline-delimited JSON streams
// (go test -json output), and YAML. NDJSON is stored as {"events": [...]}.
func decodeTestFile(data []byte) (any, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, nil
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()

	var values []any
	for {
		var v any
		if err := dec.Decode(&v); err != nil {
			if err == io.EOF {
				break
			}
			if len(values) == 0 {
				break
			}
			return nil, fmt.Errorf("decoding NDJSON test file after %d item(s): %w", len(values), err)
		}
		values = append(values, v)
	}

	if len(values) == 0 {
		var v any
		if err := yaml.Unmarshal(data, &v); err != nil {
			return nil, fmt.Errorf("decoding test file: %w", err)
		}
		return NormalizeValue(v), nil
	}

	if len(values) == 1 {
		return NormalizeValue(values[0]), nil
	}

	events := make([]any, len(values))
	for i, v := range values {
		events[i] = NormalizeValue(v)
	}
	return map[string]any{"events": events}, nil
}

func fileStem(relPath string) string {
	base := filepath.Base(relPath)
	ext := filepath.Ext(base)
	return strings.TrimSuffix(base, ext)
}

func relPathNoExt(relPath string) string {
	ext := filepath.Ext(relPath)
	return strings.TrimSuffix(relPath, ext)
}