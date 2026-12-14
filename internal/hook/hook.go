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
	"github.com/rserva/intentguard/internal/intent"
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

// humanOnlySubcommands lists the IntentGuard subcommands reserved for human
// reviewers. Agents must never invoke them.
var humanOnlySubcommands = map[string]bool{
	"approve": true,
	"reject":  true,
	"lock":    true,
}

// isHumanOnlyCommand reports whether command invokes one of the human-only
// IntentGuard subcommands (approve, reject, lock). The command is split into
// chained and piped segments and each segment is tokenized, so global flags,
// environment assignments, `env`/`command` wrappers, path prefixes such as
// ./bin/intentguard.exe, and `go run` invocations of the IntentGuard source
// tree cannot hide the subcommand.
func isHumanOnlyCommand(command string) bool {
	for _, segment := range splitCommandSegments(command) {
		if isHumanOnlyTokens(tokenizeShellWords(segment)) {
			return true
		}
	}
	return false
}

// splitCommandSegments splits a shell command into segments on the chaining
// and piping operators (newline, ;, &&, ||, and |) while respecting single and
// double quotes and backslash escapes. Empty segments are dropped.
func splitCommandSegments(command string) []string {
	var segments []string
	var current strings.Builder
	var quote rune
	escaped := false

	runes := []rune(command)
	for i := 0; i < len(runes); i++ {
		ch := runes[i]
		if escaped {
			current.WriteRune(ch)
			escaped = false
			continue
		}
		if quote == 0 && ch == '\\' {
			escaped = true
			current.WriteRune(ch)
			continue
		}
		if quote == 0 && (ch == '\'' || ch == '"') {
			quote = ch
			current.WriteRune(ch)
			continue
		}
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			current.WriteRune(ch)
			continue
		}
		if ch == '\n' || ch == ';' || ch == '|' || ch == '&' {
			segments = append(segments, current.String())
			current.Reset()
			continue
		}
		current.WriteRune(ch)
	}
	segments = append(segments, current.String())

	out := make([]string, 0, len(segments))
	for _, s := range segments {
		if strings.TrimSpace(s) != "" {
			out = append(out, s)
		}
	}
	return out
}

// tokenizeShellWords splits a shell segment into words, honouring single and
// double quotes plus backslash escaping outside single quotes.
func tokenizeShellWords(segment string) []string {
	var tokens []string
	var current strings.Builder
	started := false
	quote := rune(0)

	runes := []rune(segment)
	for i := 0; i < len(runes); i++ {
		ch := runes[i]
		switch {
		case quote == 0 && ch == '\\':
			started = true
			if i+1 < len(runes) {
				current.WriteRune(runes[i+1])
				i++
			} else {
				current.WriteRune(ch)
			}
		case quote == 0 && (ch == '\'' || ch == '"'):
			quote = ch
			started = true
		case quote != 0 && ch == quote:
			quote = 0
		case quote == 0 && (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r'):
			if started {
				tokens = append(tokens, current.String())
				current.Reset()
				started = false
			}
		default:
			current.WriteRune(ch)
			started = true
		}
	}
	if started {
		tokens = append(tokens, current.String())
	}
	return tokens
}

// isHumanOnlyTokens inspects the tokenized words of a single command segment
// and reports whether they invoke a human-only IntentGuard subcommand.
func isHumanOnlyTokens(tokens []string) bool {
	idx := 0
	for idx < len(tokens) && isEnvAssignment(tokens[idx]) {
		idx++
	}
	for idx < len(tokens) && (strings.EqualFold(tokens[idx], "env") || strings.EqualFold(tokens[idx], "command")) {
		idx++
		for idx < len(tokens) && isEnvAssignment(tokens[idx]) {
			idx++
		}
	}
	if idx >= len(tokens) {
		return false
	}

	cmdBase := strings.ToLower(filepath.Base(strings.ReplaceAll(tokens[idx], "\\", "/")))
	idx++

	switch cmdBase {
	case "intentguard", "intentguard.exe":
		return hasHumanOnlySubcommand(tokens, idx)
	case "go":
		if idx >= len(tokens) || !strings.EqualFold(tokens[idx], "run") {
			return false
		}
		idx = skipGoRunFlags(tokens, idx+1)
		if idx >= len(tokens) {
			return false
		}
		if !strings.Contains(strings.ToLower(tokens[idx]), "intentguard") {
			return false
		}
		return hasHumanOnlySubcommand(tokens, idx+1)
	}
	return false
}

// skipGoRunFlags advances past `go run` build flags, including the flags that
// take a separate value such as -tags and -ldflags.
func skipGoRunFlags(tokens []string, idx int) int {
	for idx < len(tokens) {
		tok := tokens[idx]
		if !strings.HasPrefix(tok, "-") {
			break
		}
		if strings.Contains(tok, "=") {
			idx++
			continue
		}
		switch strings.ToLower(tok) {
		case "-tags", "-compiler", "-gcflags", "-ldflags", "-toolexec", "-asmflags", "-buildmode", "-mod", "-modfile", "-overlay":
			idx += 2
		default:
			idx++
		}
	}
	return idx
}

// hasHumanOnlySubcommand advances past IntentGuard global flags and reports
// whether the following subcommand token is human-only.
func hasHumanOnlySubcommand(tokens []string, idx int) bool {
	for idx < len(tokens) {
		tok := tokens[idx]
		if tok == "--" {
			idx++
			break
		}
		if !strings.HasPrefix(tok, "-") {
			break
		}
		lower := strings.ToLower(tok)
		if strings.Contains(lower, "=") {
			idx++
			continue
		}
		if lower == "--repo" || lower == "-repo" {
			idx += 2
			continue
		}
		idx++
	}
	if idx >= len(tokens) {
		return false
	}
	return humanOnlySubcommands[strings.ToLower(tokens[idx])]
}

// isEnvAssignment reports whether tok is a leading KEY=VAL environment
// assignment such as INTENTGUARD_HOME=/srv.
func isEnvAssignment(tok string) bool {
	eq := strings.Index(tok, "=")
	if eq <= 0 {
		return false
	}
	key := tok[:eq]
	if key[0] >= '0' && key[0] <= '9' {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if c == '_' {
			continue
		}
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		return false
	}
	return true
}

// mutatingRe matches shell constructs that mutate files or state. It is
// matched case-insensitively on Windows by lowercasing the command first.
var mutatingRe = regexp.MustCompile(`(>>|>|\bset-content\b|\badd-content\b|\bout-file\b|\bremove-item\b|\bmove-item\b|\bcopy-item\b|\brename-item\b|\bnew-item\b|\brm\s|\bmv\s|\bcp\s|\btee\s|sed -i|git checkout --|git restore|\bdel\s|\berase\s)`)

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
	return HandlePreToolUseWithRepo("", stdin, stdout)
}

// HandlePreToolUseWithRepo behaves like HandlePreToolUse but honours an
// explicit repository override. When repoFlag is non-empty it is used as the
// starting point for repository discovery before falling back to the payload
// CWD, the first workspace path, and the process working directory.
func HandlePreToolUseWithRepo(repoFlag string, stdin io.Reader, stdout io.Writer) error {
	data, err := io.ReadAll(stdin)
	if err != nil {
		return fmt.Errorf("reading hook input: %w", err)
	}

	var input PreToolUseInput
	if err := json.Unmarshal(data, &input); err != nil {
		return fmt.Errorf("parsing hook input: %w", err)
	}

	repoRoot, err := resolveRepoRootWithOverride(repoFlag, &input)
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

// InstallGitHooks writes a POSIX sh pre-commit hook into the repository's git
// hooks directory that runs `intentguard check-lock` and
// `intentguard verify --skip-agent`. It supports both a normal .git directory
// and a .git file that points at a linked worktree or submodule gitdir. It
// returns the path of the written hook file.
func InstallGitHooks(repoRoot string) (string, error) {
	gitDir, err := resolveGitDir(repoRoot)
	if err != nil {
		return "", err
	}

	hooksDir := filepath.Join(gitDir, "hooks")
	if err := os.MkdirAll(hooksDir, 0o755); err != nil {
		return "", fmt.Errorf("creating hooks directory: %w", err)
	}

	hookPath := filepath.Join(hooksDir, "pre-commit")
	if existing, rerr := os.ReadFile(hookPath); rerr == nil {
		if !strings.Contains(string(existing), "# IntentGuard pre-commit hook") {
			return "", fmt.Errorf("refusing to overwrite existing non-IntentGuard pre-commit hook at %s", hookPath)
		}
	} else if !os.IsNotExist(rerr) {
		return "", fmt.Errorf("reading %s: %w", hookPath, rerr)
	}

	if err := os.WriteFile(hookPath, []byte(preCommitHookScript), 0o755); err != nil {
		return "", fmt.Errorf("writing %s: %w", hookPath, err)
	}

	return hookPath, nil
}

// resolveGitDir returns the git directory for repoRoot. When <repoRoot>/.git
// is a regular file its `gitdir: <path>` line is parsed and resolved relative
// to repoRoot when it is not already absolute.
func resolveGitDir(repoRoot string) (string, error) {
	gitPath := filepath.Join(repoRoot, ".git")
	info, err := os.Stat(gitPath)
	if err != nil {
		return "", fmt.Errorf("not a git repository (no .git at %s): %w", gitPath, err)
	}
	if info.IsDir() {
		return gitPath, nil
	}

	data, err := os.ReadFile(gitPath)
	if err != nil {
		return "", fmt.Errorf("reading %s: %w", gitPath, err)
	}

	gitDir := ""
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if strings.HasPrefix(trimmed, "gitdir:") {
			gitDir = strings.TrimSpace(strings.TrimPrefix(trimmed, "gitdir:"))
			break
		}
	}
	if gitDir == "" {
		return "", fmt.Errorf("%s is not a directory and contains no `gitdir:` entry", gitPath)
	}

	if !filepath.IsAbs(gitDir) {
		gitDir = filepath.Join(repoRoot, gitDir)
	}
	gitDir = filepath.Clean(gitDir)

	info, err = os.Stat(gitDir)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("resolved gitdir %s is not a directory", gitDir)
	}
	return gitDir, nil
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

// resolveRepoRoot determines the repository root from the hook input.
func resolveRepoRoot(input *PreToolUseInput) (string, error) {
	return resolveRepoRootWithOverride("", input)
}

// resolveRepoRootWithOverride determines the repository root for a hook
// invocation. When repoFlag is non-empty it is tried first, falling back to its
// absolute form when it does not itself locate a repository. Otherwise the
// payload CWD is tried first, then the first workspace path, then the current
// working directory.
func resolveRepoRootWithOverride(repoFlag string, input *PreToolUseInput) (string, error) {
	if flag := strings.TrimSpace(repoFlag); flag != "" {
		if root, err := config.FindRepoRoot(flag); err == nil {
			return root, nil
		}
		if abs, aerr := filepath.Abs(flag); aerr == nil {
			if root, rerr := config.FindRepoRoot(abs); rerr == nil {
				return root, nil
			}
		}
	}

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

	return "", fmt.Errorf("could not locate intentguard.yaml or .git from repo=%q cwd=%q workspace=%v", repoFlag, input.CWD, input.WorkspacePaths)
}

// checkTargetPath returns a blocked decision when targetPath is protected.
// Both the literal path and its symlink-resolved equivalent are checked so a
// symlink pointing at a protected file cannot be used to bypass the guard.
func checkTargetPath(repoRoot string, cfg *config.Config, targetPath string) (PreToolUseOutput, bool) {
	protected, pattern := cfg.IsProtectedPath(repoRoot, targetPath)

	resolved := ""
	if !protected {
		if r, ok := resolveSymlinkPath(repoRoot, targetPath); ok && r != "" {
			checkRoot := repoRoot
			if absRoot, err := filepath.Abs(repoRoot); err == nil {
				if resolvedRoot, err := filepath.EvalSymlinks(absRoot); err == nil {
					checkRoot = resolvedRoot
				}
			}
			if p, pat := cfg.IsProtectedPath(checkRoot, r); p {
				protected = true
				pattern = pat
				resolved = r
			}
		}
	}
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
	if resolved != "" {
		reason += fmt.Sprintf(" (path resolves through a symlink to %q)", resolved)
	}
	return PreToolUseOutput{Decision: cfg.Hook.Mode, Reason: reason}, true
}

// resolveSymlinkPath resolves symlinks for targetPath relative to repoRoot.
// When the path itself cannot be resolved (for example because it does not
// exist yet), the nearest existing ancestor directory is resolved and the
// remaining relative suffix is re-appended, so a symlinked directory leading
// to a protected file is still detected.
func resolveSymlinkPath(repoRoot string, targetPath string) (string, bool) {
	trimmed := strings.TrimSpace(targetPath)
	if trimmed == "" {
		return "", false
	}

	candidate := trimmed
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(repoRoot, candidate)
	}
	candidate = filepath.Clean(candidate)

	if resolved, err := filepath.EvalSymlinks(candidate); err == nil {
		return resolved, true
	}

	abs := candidate
	var missing []string
	for {
		if _, err := os.Lstat(abs); err == nil {
			break
		}
		parent := filepath.Dir(abs)
		if parent == abs {
			return "", false
		}
		missing = append(missing, filepath.Base(abs))
		abs = parent
	}

	resolvedParent, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", false
	}
	for i := len(missing) - 1; i >= 0; i-- {
		resolvedParent = filepath.Join(resolvedParent, missing[i])
	}
	if resolvedParent == candidate {
		return "", false
	}
	return resolvedParent, true
}

// checkCommand returns a blocked decision when a shell command invokes a
// human-only IntentGuard subcommand or mutates protected files.
func checkCommand(repoRoot string, cfg *config.Config, command string) (PreToolUseOutput, bool) {
	if isHumanOnlyCommand(command) {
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

// findIntentID scans the configured intents directory for an intent that owns
// relPath, returning its ID or a placeholder. An intent owns a path when the
// intent document itself lives at that path, when one of its checks targets
// that path as a policy file, or when one of its scope globs matches it.
func findIntentID(cfg *config.Config, repoRoot, relPath string) string {
	docs, err := intent.LoadAll(repoRoot, cfg.IntentsDir)
	if err != nil {
		return "<intent-id>"
	}

	for _, doc := range docs {
		if doc == nil || strings.TrimSpace(doc.ID) == "" {
			continue
		}
		if sameRepoPath(doc.FilePath, relPath) {
			return doc.ID
		}
		for _, c := range doc.Checks {
			if sameRepoPath(c.Policy, relPath) {
				return doc.ID
			}
		}
		for _, scope := range doc.Scope {
			if config.MatchGlob(scope, relPath) {
				return doc.ID
			}
		}
	}

	return "<intent-id>"
}

// sameRepoPath compares two repository-relative paths, normalizing slashes and
// stripping a leading "./". Comparison is case-insensitive on Windows.
func sameRepoPath(a, b string) bool {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if a == "" || b == "" {
		return false
	}
	a = strings.TrimPrefix(filepath.ToSlash(a), "./")
	b = strings.TrimPrefix(filepath.ToSlash(b), "./")
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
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