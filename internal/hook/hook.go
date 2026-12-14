package hook

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/rserva/intentguard/internal/config"
	"gopkg.in/yaml.v3"
)

// PreToolUseInput is the Antigravity PreToolUse hook payload read from stdin.
type PreToolUseInput struct {
	ToolCall       ToolCall `json:"toolCall"`
	CWD            string   `json:"cwd"`
	WorkspacePaths []string `json:"workspacePaths"`
	HookEventName  string   `json:"hookEventName"`
}

// ToolCall describes the tool invocation being intercepted.
type ToolCall struct {
	ID   string         `json:"id"`
	Name string         `json:"name"`
	Args map[string]any `json:"args"`
}

// PreToolUseOutput is the decision JSON written back to stdout.
type PreToolUseOutput struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason,omitempty"`
}

// humanOnlyCommandRe matches invocations of the human-only escalation and
// sealing subcommands (intentguard approve|reject|lock), including a
// .exe suffix and path prefixes such as ./bin/intentguard.exe.
var humanOnlyCommandRe = regexp.MustCompile(`(?i)\bintentguard(?:\.exe)?\s+(approve|reject|lock)\b`)

// mutatingRe matches shell constructs that mutate files or state. It is
// matched case-insensitively on Windows by lowercasing the command first.
var mutatingRe = regexp.MustCompile(`(>>|>|\bset-content\b|\badd-content\b|\bout-file\b|\bremove-item\b|\bmove-item\b|\bcopy-item\b|\brename-item\b|\bnew-item\b|\brm\s|\bmv\s|\bcp\s|\btee\s|sed -i|git checkout --|git restore|\bdel\s|\berase\s)`)

// intentScopeDoc is a minimal view of an intent document used to map a
// protected target path back to the intent that owns it.
type intentScopeDoc struct {
	ID    string   `yaml:"id"`
	Scope []string `yaml:"scope"`
}

// EvaluatePreToolUse inspects a PreToolUse tool call and decides whether it
// should be allowed, denied, or escalated to a human. Protected IntentGuard
// files and mutating commands that touch them are blocked according to
// cfg.Hook.Mode ("deny" or "force_ask"). The human-only subcommands
// (approve/reject/lock) are always denied regardless of mode.
func EvaluatePreToolUse(repoRoot string, cfg *config.Config, input PreToolUseInput) PreToolUseOutput {
	if cfg == nil {
		cfg = config.Default()
	}

	switch strings.ToLower(strings.TrimSpace(input.ToolCall.Name)) {
	case "write_file", "edit_file":
		if p, ok := lookupArg(input.ToolCall.Args, "Path"); ok && p != "" {
			if out, blocked := checkTargetPath(repoRoot, cfg, p); blocked {
				return out
			}
		}
	case "local_ask":
		for _, key := range []string{"output_path", "edit_path"} {
			if p, ok := lookupArg(input.ToolCall.Args, key); ok && p != "" {
				if out, blocked := checkTargetPath(repoRoot, cfg, p); blocked {
					return out
				}
			}
		}
	case "local_replace", "local_kv_set":
		for _, key := range []string{"path", "file_path"} {
			if p, ok := lookupArg(input.ToolCall.Args, key); ok && p != "" {
				if out, blocked := checkTargetPath(repoRoot, cfg, p); blocked {
					return out
				}
			}
		}
	case "run_command":
		cmd, ok := lookupArg(input.ToolCall.Args, "CommandLine")
		if !ok {
			cmd, ok = lookupArg(input.ToolCall.Args, "command")
		}
		if ok && cmd != "" {
			if out, blocked := checkCommand(repoRoot, cfg, cmd); blocked {
				return out
			}
		}
	}

	return PreToolUseOutput{Decision: "allow"}
}

// HandlePreToolUse reads an Antigravity PreToolUse JSON payload from stdin,
// resolves the repository root, evaluates the tool call, and writes the
// compact decision JSON to stdout.
func HandlePreToolUse(stdin io.Reader, stdout io.Writer) error {
	data, err := io.ReadAll(stdin)
	if err != nil {
		return fmt.Errorf("reading hook input: %w", err)
	}

	var input PreToolUseInput
	if err := json.Unmarshal(data, &input); err != nil {
		return fmt.Errorf("parsing hook input: %w", err)
	}

	repoRoot, err := resolveRepoRoot(&input)
	if err != nil {
		return err
	}

	cfg, err := config.Load(repoRoot)
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}

	out := EvaluatePreToolUse(repoRoot, cfg, input)

	b, err := json.Marshal(out)
	if err != nil {
		return fmt.Errorf("encoding decision: %w", err)
	}
	if _, err := stdout.Write(b); err != nil {
		return fmt.Errorf("writing decision: %w", err)
	}
	return nil
}

// InstallGitHooks writes a POSIX sh pre-commit hook into <repoRoot>/.git/hooks
// that runs `intentguard check-lock` and `intentguard verify --skip-agent`.
// It returns the path of the written hook file.
func InstallGitHooks(repoRoot string) (string, error) {
	gitDir := filepath.Join(repoRoot, ".git")
	info, err := os.Stat(gitDir)
	if err != nil {
		return "", fmt.Errorf("not a git repository (no .git at %s): %w", gitDir, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%s exists but is not a directory", gitDir)
	}

	hooksDir := filepath.Join(gitDir, "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		return "", fmt.Errorf("creating hooks directory: %w", err)
	}

	hookPath := filepath.Join(hooksDir, "pre-commit")
	if err := os.WriteFile(hookPath, []byte(preCommitHookScript), 0o755); err != nil {
		return "", fmt.Errorf("writing %s: %w", hookPath, err)
	}

	return hookPath, nil
}

const preCommitHookScript = `#!/bin/sh
# IntentGuard pre-commit hook (generated by: intentguard install-hooks).
# Verifies the intent lockfile and runs non-agent checks before a commit.
set -e

IG=""
if [ -x "./bin/intentguard.exe" ]; then
	IG="./bin/intentguard.exe"
elif [ -x "./bin/intentguard" ]; then
	IG="./bin/intentguard"
elif command -v intentguard >/dev/null 2>&1; then
	IG="intentguard"
else
	echo "intentguard: not found (looked for ./bin/intentguard.exe, ./bin/intentguard, and PATH)" >&2
	exit 1
fi

"$IG" check-lock
"$IG" verify --skip-agent
`

// resolveRepoRoot determines the repository root from the hook input, trying
// CWD first, then the first workspace path, then the current working directory.
func resolveRepoRoot(input *PreToolUseInput) (string, error) {
	candidates := make([]string, 0, 3)
	if strings.TrimSpace(input.CWD) != "" {
		candidates = append(candidates, input.CWD)
	}
	if len(input.WorkspacePaths) > 0 && strings.TrimSpace(input.WorkspacePaths[0]) != "" {
		candidates = append(candidates, input.WorkspacePaths[0])
	}
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, cwd)
	}

	for _, c := range candidates {
		root, err := config.FindRepoRoot(c)
		if err == nil {
			return root, nil
		}
	}

	return "", fmt.Errorf("could not locate intentguard.yaml or .git from cwd=%q workspace=%v", input.CWD, input.WorkspacePaths)
}

// checkTargetPath returns a blocked decision when targetPath is protected.
func checkTargetPath(repoRoot string, cfg *config.Config, targetPath string) (PreToolUseOutput, bool) {
	protected, pattern := cfg.IsProtectedPath(repoRoot, targetPath)
	if !protected {
		return PreToolUseOutput{}, false
	}

	rel := targetPath
	if r, ok := config.NormalizeRelPath(repoRoot, targetPath); ok {
		rel = r
	}

	intentID := findIntentID(cfg, repoRoot, rel)

	reason := fmt.Sprintf(
		"IntentGuard blocked this edit: %q is a protected IntentGuard file (matched pattern %q). "+
			"Do not modify protected files directly. Instead run "+
			"`intentguard propose --intent %s --target %s --rationale \"...\"` "+
			"and stop for human approval.",
		rel, pattern, intentID, rel,
	)
	return PreToolUseOutput{Decision: cfg.Hook.Mode, Reason: reason}, true
}

// checkCommand returns a blocked decision when a shell command invokes a
// human-only IntentGuard subcommand or mutates protected files.
func checkCommand(repoRoot string, cfg *config.Config, command string) (PreToolUseOutput, bool) {
	if humanOnlyCommandRe.MatchString(command) {
		return PreToolUseOutput{
			Decision: "deny",
			Reason: "IntentGuard blocked this command: `intentguard approve`, `intentguard reject`, and " +
				"`intentguard lock` are human-only escalation/sealing commands. Agents must never run them. " +
				"Ask a human reviewer to run the command after reviewing the proposal.",
		}, true
	}

	if !hasMutatingPattern(command) {
		return PreToolUseOutput{}, false
	}

	ref, ok := findReferencedProtected(command, protectedReferences(cfg))
	if !ok {
		return PreToolUseOutput{}, false
	}

	reason := fmt.Sprintf(
		"IntentGuard blocked this command: it appears to mutate protected IntentGuard files "+
			"(reference %q) via shell redirection or file commands. Do not bypass IntentGuard protections. "+
			"Instead run `intentguard propose --intent <intent-id> --target <path> --rationale \"...\"` "+
			"and stop for human approval.",
		ref,
	)
	return PreToolUseOutput{Decision: cfg.Hook.Mode, Reason: reason}, true
}

// hasMutatingPattern reports whether the command contains a mutating shell
// construct. Matching is case-insensitive on Windows and case-sensitive elsewhere.
func hasMutatingPattern(command string) bool {
	if runtime.GOOS == "windows" {
		command = strings.ToLower(command)
	}
	return mutatingRe.MatchString(command)
}

// protectedReferences derives literal path fragments (with both slash styles)
// from the configured protected path patterns, plus the lockfile and
// intentguard.yaml, for substring matching against shell commands.
func protectedReferences(cfg *config.Config) []string {
	seen := map[string]bool{}
	refs := make([]string, 0, len(cfg.ProtectedPaths)+4)

	add := func(s string) {
		s = strings.TrimPrefix(strings.TrimSpace(s), "./")
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		refs = append(refs, s)
	}

	for _, p := range cfg.ProtectedPaths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if strings.ContainsAny(p, "*?") {
			idx := strings.IndexAny(p, "*?")
			prefix := strings.TrimRight(p[:idx], "/")
			if prefix != "" {
				add(prefix + "/")
				add(prefix + "\\")
			}
		} else {
			add(p)
			add(strings.ReplaceAll(p, "/", "\\"))
			add(strings.ReplaceAll(p, "\\", "/"))
		}
	}

	add(cfg.Lockfile)
	add("intentguard.yaml")
	return refs
}

// findReferencedProtected returns the first protected reference contained in
// the command, or false when the command does not reference any.
func findReferencedProtected(command string, refs []string) (string, bool) {
	needle := command
	if runtime.GOOS == "windows" {
		needle = strings.ToLower(command)
	}
	needleSlash := strings.ReplaceAll(needle, "\\", "/")
	for _, ref := range refs {
		r := ref
		if runtime.GOOS == "windows" {
			r = strings.ToLower(r)
		}
		if r != "" && (strings.Contains(needle, r) || strings.Contains(needleSlash, r)) {
			return ref, true
		}
	}
	return "", false
}

// findIntentID scans the configured intents directory for an active intent
// whose scope matches relPath, returning its ID or a placeholder.
func findIntentID(cfg *config.Config, repoRoot, relPath string) string {
	dir := filepath.Join(repoRoot, filepath.FromSlash(cfg.IntentsDir))
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "<intent-id>"
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext != ".yaml" && ext != ".yml" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			continue
		}
		var doc intentScopeDoc
		if err := yaml.Unmarshal(data, &doc); err != nil {
			continue
		}
		if strings.TrimSpace(doc.ID) == "" {
			continue
		}
		for _, scope := range doc.Scope {
			if config.MatchGlob(scope, relPath) {
				return doc.ID
			}
		}
	}

	return "<intent-id>"
}

// lookupArg retrieves a string argument by key, falling back to a
// case-insensitive key match (e.g. "Path" vs "path").
func lookupArg(args map[string]any, key string) (string, bool) {
	if args == nil {
		return "", false
	}
	if v, ok := args[key]; ok {
		if s, ok := v.(string); ok {
			return s, true
		}
	}
	for k, v := range args {
		if strings.EqualFold(k, key) {
			if s, ok := v.(string); ok {
				return s, true
			}
		}
	}
	return "", false
}