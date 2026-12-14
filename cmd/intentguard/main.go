package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/rserva/intentguard/internal/check"
	agentcheck "github.com/rserva/intentguard/internal/check/agent"
	celcheck "github.com/rserva/intentguard/internal/check/cel"
	regocheck "github.com/rserva/intentguard/internal/check/rego"
	"github.com/rserva/intentguard/internal/config"
	"github.com/rserva/intentguard/internal/evidence"
	"github.com/rserva/intentguard/internal/escalate"
	"github.com/rserva/intentguard/internal/hook"
	"github.com/rserva/intentguard/internal/intent"
	"github.com/rserva/intentguard/internal/lock"
	"github.com/rserva/intentguard/internal/report"
)

const usageText = `intentguard - intent-driven guardrails for agentic coding

Usage:
  intentguard [--repo <dir>] <command> [flags]

Commands:
  list                              List all intent documents
  check-lock                        Verify the intent lockfile is untampered
  lock                              Seal the intent lockfile (human-only)
  verify                            Run all intent checks against evidence
  propose                           Create a change proposal for a protected file
  proposals [list|show <id>]        List or show change proposals
  approve <id>                      Approve a proposal (human-only)
  reject <id>                       Reject a proposal (human-only)
  hook pre-tool-use                 Handle an Antigravity PreToolUse hook event
  install-hooks                     Install the git pre-commit hook
  help                              Show this help

Global flags:
  --repo <dir>                      Repository root (default: auto-detect)

Use "intentguard <command> --help" for more information about a command.
`

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	repoFlag, rest, err := extractRepoFlag(args)
	if err != nil {
		return fail(err)
	}
	if len(rest) == 0 {
		printUsage(os.Stdout)
		return 0
	}

	cmd := rest[0]
	sub := rest[1:]

	switch cmd {
	case "list":
		return cmdList(repoFlag, sub)
	case "check-lock":
		return cmdCheckLock(repoFlag, sub)
	case "lock":
		return cmdLock(repoFlag, sub)
	case "verify":
		return cmdVerify(repoFlag, sub)
	case "propose":
		return cmdPropose(repoFlag, sub)
	case "proposals":
		return cmdProposals(repoFlag, sub)
	case "approve":
		return cmdApprove(repoFlag, sub)
	case "reject":
		return cmdReject(repoFlag, sub)
	case "hook":
		return cmdHook(repoFlag, sub)
	case "install-hooks":
		return cmdInstallHooks(repoFlag, sub)
	case "help", "--help", "-h":
		printUsage(os.Stdout)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "intentguard: unknown command %q\n\n", cmd)
		printUsage(os.Stderr)
		return 1
	}
}

// valueTakingFlags lists subcommand flags that consume the next argument as
// their value. A --repo/-repo token appearing in that position is the value of
// the preceding flag (e.g. `--rationale "--repo"`), not the global repo flag.
var valueTakingFlags = map[string]bool{
	"--rationale":        true,
	"--proposed-content": true,
	"--proposed-file":    true,
	"--note":             true,
	"--reason":           true,
	"--by":               true,
	"--approver":         true,
	"--reviewer":         true,
	"--target":           true,
	"--intent":           true,
	"--format":           true,
	"--agent-backend":    true,
	"--id":               true,
}

func extractRepoFlag(args []string) (string, []string, error) {
	var repo string
	remaining := make([]string, 0, len(args))
	terminated := false
	pendingValue := false
	for i := 0; i < len(args); i++ {
		arg := args[i]

		// Everything after a bare `--` is positional: never treat it as a flag.
		if terminated {
			remaining = append(remaining, arg)
			continue
		}

		// This argument is the value of the preceding value-taking flag, so it
		// must be passed through untouched even if it looks like --repo.
		if pendingValue {
			pendingValue = false
			remaining = append(remaining, arg)
			continue
		}

		switch {
		case arg == "--":
			terminated = true
			remaining = append(remaining, arg)
		case arg == "--repo" || arg == "-repo":
			if i+1 >= len(args) {
				return "", nil, fmt.Errorf("%s requires a directory path", arg)
			}
			repo = args[i+1]
			i++
		case strings.HasPrefix(arg, "--repo="):
			repo = strings.TrimPrefix(arg, "--repo=")
		case strings.HasPrefix(arg, "-repo="):
			repo = strings.TrimPrefix(arg, "-repo=")
		case valueTakingFlags[arg]:
			pendingValue = true
			remaining = append(remaining, arg)
		default:
			remaining = append(remaining, arg)
		}
	}
	return repo, remaining, nil
}

func resolveRepoRoot(repoFlag string) (string, error) {
	if strings.TrimSpace(repoFlag) != "" {
		abs, err := filepath.Abs(repoFlag)
		if err != nil {
			return "", fmt.Errorf("resolving repo path %q: %w", repoFlag, err)
		}
		return abs, nil
	}
	root, err := config.FindRepoRoot(".")
	if err != nil {
		return "", err
	}
	return root, nil
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, usageText)
}

func fail(err error) int {
	fmt.Fprintf(os.Stderr, "intentguard: %v\n", err)
	return 1
}

func cmdList(repoFlag string, args []string) int {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: intentguard [--repo <dir>] list")
	}
	if err := fs.Parse(args); err != nil {
		return 1
	}

	repoRoot, err := resolveRepoRoot(repoFlag)
	if err != nil {
		return fail(err)
	}

	cfg, err := config.Load(repoRoot)
	if err != nil {
		return fail(err)
	}

	docs, err := intent.LoadAll(repoRoot, cfg.IntentsDir)
	if err != nil {
		return fail(err)
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tKIND\tSTATUS\tSEVERITY\tENGINES\tTITLE")
	for _, doc := range docs {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
			doc.ID,
			doc.Kind,
			doc.Status,
			doc.Severity,
			uniqueEngines(doc),
			doc.Title,
		)
	}
	if err := w.Flush(); err != nil {
		return fail(err)
	}
	return 0
}

func uniqueEngines(doc *intent.IntentDoc) string {
	seen := make(map[string]bool)
	engines := make([]string, 0, len(doc.Checks))
	for _, c := range doc.Checks {
		if c.Engine == "" || seen[c.Engine] {
			continue
		}
		seen[c.Engine] = true
		engines = append(engines, c.Engine)
	}
	sort.Strings(engines)
	return strings.Join(engines, ",")
}

func cmdCheckLock(repoFlag string, args []string) int {
	fs := flag.NewFlagSet("check-lock", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: intentguard [--repo <dir>] check-lock")
	}
	if err := fs.Parse(args); err != nil {
		return 1
	}

	repoRoot, err := resolveRepoRoot(repoFlag)
	if err != nil {
		return fail(err)
	}

	cfg, err := config.Load(repoRoot)
	if err != nil {
		return fail(err)
	}

	diff, err := lock.Verify(repoRoot, cfg)
	if err != nil {
		return fail(err)
	}

	if !diff.IsClean() {
		printLockDiff(os.Stderr, diff)
		return 2
	}

	fmt.Fprintln(os.Stdout, "OK")
	return 0
}

func printLockDiff(w io.Writer, diff lock.LockDiff) {
	if diff.MissingLock {
		fmt.Fprintln(w, "lockfile is missing; run `intentguard lock --approver <name> --reason <msg>` to create it")
		return
	}
	if len(diff.Modified) > 0 {
		fmt.Fprintln(w, "modified protected files:")
		for _, f := range diff.Modified {
			fmt.Fprintf(w, "  M %s\n", f)
		}
	}
	if len(diff.Added) > 0 {
		fmt.Fprintln(w, "added protected files:")
		for _, f := range diff.Added {
			fmt.Fprintf(w, "  A %s\n", f)
		}
	}
	if len(diff.Removed) > 0 {
		fmt.Fprintln(w, "removed protected files:")
		for _, f := range diff.Removed {
			fmt.Fprintf(w, "  D %s\n", f)
		}
	}
}

func cmdLock(repoFlag string, args []string) int {
	fs := flag.NewFlagSet("lock", flag.ContinueOnError)
	approver := fs.String("approver", "", "approver name (required)")
	reason := fs.String("reason", "", "reason for sealing the lockfile")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: intentguard [--repo <dir>] lock --approver <name> [--reason <msg>]")
	}
	if err := fs.Parse(args); err != nil {
		return 1
	}

	if strings.TrimSpace(*approver) == "" {
		fmt.Fprintln(os.Stderr, "intentguard: --approver is required")
		return 1
	}

	repoRoot, err := resolveRepoRoot(repoFlag)
	if err != nil {
		return fail(err)
	}

	cfg, err := config.Load(repoRoot)
	if err != nil {
		return fail(err)
	}

	lf, err := lock.Seal(repoRoot, cfg, *approver, *reason)
	if err != nil {
		return fail(err)
	}

	fmt.Fprintf(os.Stdout, "Sealed %d protected files into %s\n", len(lf.Files), cfg.Lockfile)
	return 0
}

func cmdVerify(repoFlag string, args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	probes := fs.Bool("probes", false, "run evidence probes before checking")
	skipAgent := fs.Bool("skip-agent", false, "skip agent-engine checks")
	agentBackend := fs.String("agent-backend", "", "override agent backend (mock|openai-compat|command)")
	format := fs.String("format", "text", "output format (text|json|markdown)")
	skipLock := fs.Bool("skip-lock", false, "skip lockfile verification")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: intentguard [--repo <dir>] verify [--probes] [--skip-agent] [--agent-backend <backend>] [--format <text|json|markdown>] [--skip-lock]")
	}
	if err := fs.Parse(args); err != nil {
		return 1
	}

	switch *format {
	case "text", "json", "markdown":
	default:
		fmt.Fprintf(os.Stderr, "intentguard: invalid --format %q (want text|json|markdown)\n", *format)
		return 1
	}

	repoRoot, err := resolveRepoRoot(repoFlag)
	if err != nil {
		return fail(err)
	}

	cfg, err := config.Load(repoRoot)
	if err != nil {
		return fail(err)
	}

	if !*skipLock {
		diff, err := lock.Verify(repoRoot, cfg)
		if err != nil {
			return fail(err)
		}
		if !diff.IsClean() {
			fmt.Fprintln(os.Stderr, "intentguard: lockfile verification failed; protected files have changed")
			printLockDiff(os.Stderr, diff)
			return 2
		}
	}

	docs, err := intent.LoadAll(repoRoot, cfg.IntentsDir)
	if err != nil {
		return fail(err)
	}
	if err := intent.ValidateAll(repoRoot, docs); err != nil {
		return fail(err)
	}

	ctx := context.Background()
	bundle, err := evidence.Collect(ctx, repoRoot, cfg, *probes)
	if err != nil {
		return fail(err)
	}

	reviewerCfg := cfg.AgentReviewer
	if strings.TrimSpace(*agentBackend) != "" {
		reviewerCfg.Backend = *agentBackend
	}

	registry := check.NewRegistry()
	registry.Register("cel", celcheck.New(repoRoot))
	registry.Register("rego", regocheck.New(repoRoot))
	registry.Register("agent", agentcheck.New(repoRoot, reviewerCfg))

	runner := check.NewRunner(registry)
	rep, err := runner.RunAll(ctx, docs, bundle, check.RunOptions{SkipAgent: *skipAgent})
	if err != nil {
		return fail(err)
	}

	if err := report.Render(os.Stdout, rep, *format); err != nil {
		return fail(err)
	}

	if rep.HasFailures() {
		return 1
	}
	return 0
}

func cmdPropose(repoFlag string, args []string) int {
	fs := flag.NewFlagSet("propose", flag.ContinueOnError)
	intentID := fs.String("intent", "", "intent ID (required)")
	target := fs.String("target", "", "target protected path (required)")
	rationale := fs.String("rationale", "", "rationale for the change (required)")
	proposedFile := fs.String("proposed-file", "", "path to file containing proposed content")
	proposedContent := fs.String("proposed-content", "", "inline proposed content")
	by := fs.String("by", "agent", "proposer name")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: intentguard [--repo <dir>] propose --intent <id> --target <path> --rationale <msg> [--proposed-file <file> | --proposed-content <str>] [--by <name>]")
	}
	if err := fs.Parse(args); err != nil {
		return 1
	}

	if strings.TrimSpace(*intentID) == "" || strings.TrimSpace(*target) == "" || strings.TrimSpace(*rationale) == "" {
		fmt.Fprintln(os.Stderr, "intentguard: --intent, --target, and --rationale are required")
		return 1
	}

	if strings.TrimSpace(*proposedFile) != "" && strings.TrimSpace(*proposedContent) != "" {
		return fail(fmt.Errorf("--proposed-file and --proposed-content are mutually exclusive"))
	}

	var content string
	if strings.TrimSpace(*proposedFile) != "" {
		data, err := os.ReadFile(*proposedFile)
		if err != nil {
			return fail(fmt.Errorf("reading proposed file %s: %w", *proposedFile, err))
		}
		content = string(data)
	} else {
		content = *proposedContent
	}

	repoRoot, err := resolveRepoRoot(repoFlag)
	if err != nil {
		return fail(err)
	}

	cfg, err := config.Load(repoRoot)
	if err != nil {
		return fail(err)
	}

	p, err := escalate.CreateProposal(repoRoot, cfg, *intentID, *target, *rationale, *by, content)
	if err != nil {
		return fail(err)
	}

	fmt.Fprintf(os.Stdout, "Created proposal %s for %s\n", p.ID, p.TargetPath)
	fmt.Fprintf(os.Stdout, "Status: %s\n", p.Status)
	fmt.Fprintf(os.Stdout, "Awaiting human approval via `intentguard approve %s --approver <name>`\n", p.ID)
	return 0
}

func cmdProposals(repoFlag string, args []string) int {
	fs := flag.NewFlagSet("proposals", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: intentguard [--repo <dir>] proposals [list|show <id>]")
	}
	if err := fs.Parse(args); err != nil {
		return 1
	}

	rest := fs.Args()
	action := "list"
	var id string
	if len(rest) > 0 {
		switch rest[0] {
		case "list":
			action = "list"
		case "show":
			action = "show"
			if len(rest) < 2 {
				fmt.Fprintln(os.Stderr, "intentguard: proposals show requires a proposal ID")
				return 1
			}
			id = rest[1]
		default:
			if strings.HasPrefix(rest[0], "-") {
				fmt.Fprintf(os.Stderr, "intentguard: unknown flag %q for proposals\n", rest[0])
				return 1
			}
			if !strings.HasPrefix(rest[0], "PROP-") {
				fmt.Fprintf(os.Stderr, "intentguard: unknown proposals subcommand or invalid ID %q (expected list|show <id>)\n", rest[0])
				return 1
			}
			action = "show"
			id = rest[0]
		}
	}

	repoRoot, err := resolveRepoRoot(repoFlag)
	if err != nil {
		return fail(err)
	}

	cfg, err := config.Load(repoRoot)
	if err != nil {
		return fail(err)
	}

	switch action {
	case "list":
		proposals, err := escalate.ListProposals(repoRoot, cfg)
		if err != nil {
			return fail(err)
		}
		if len(proposals) == 0 {
			fmt.Fprintln(os.Stdout, "No proposals found.")
			return 0
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tINTENT\tTARGET\tSTATUS\tPROPOSED BY\tCREATED")
		for _, p := range proposals {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
				p.ID, p.IntentID, p.TargetPath, p.Status, p.ProposedBy, p.CreatedAt)
		}
		if err := w.Flush(); err != nil {
			return fail(err)
		}
	case "show":
		p, err := escalate.GetProposal(repoRoot, cfg, id)
		if err != nil {
			return fail(err)
		}
		printProposal(os.Stdout, p)
	}
	return 0
}

func printProposal(w io.Writer, p *escalate.Proposal) {
	fmt.Fprintf(w, "ID:          %s\n", p.ID)
	fmt.Fprintf(w, "Intent:      %s\n", p.IntentID)
	fmt.Fprintf(w, "Target:      %s\n", p.TargetPath)
	fmt.Fprintf(w, "Status:      %s\n", p.Status)
	fmt.Fprintf(w, "Rationale:   %s\n", p.Rationale)
	fmt.Fprintf(w, "Proposed By: %s\n", p.ProposedBy)
	fmt.Fprintf(w, "Created At:  %s\n", p.CreatedAt)
	if p.ReviewedBy != "" {
		fmt.Fprintf(w, "Reviewed By: %s\n", p.ReviewedBy)
	}
	if p.ReviewedAt != "" {
		fmt.Fprintf(w, "Reviewed At: %s\n", p.ReviewedAt)
	}
	if p.ReviewNote != "" {
		fmt.Fprintf(w, "Review Note: %s\n", p.ReviewNote)
	}
	if p.DiffPreview != "" {
		fmt.Fprintf(w, "\nDiff Preview:\n%s\n", p.DiffPreview)
	}
}

func cmdApprove(repoFlag string, args []string) int {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	approver := fs.String("approver", "", "approver name (required)")
	note := fs.String("note", "", "review note")
	idFlag := fs.String("id", "", "proposal ID")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: intentguard [--repo <dir>] approve <id> --approver <name> [--note <msg>]")
	}

	var leadingID string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		leadingID = args[0]
		args = args[1:]
	}

	if err := fs.Parse(args); err != nil {
		return 1
	}

	id := firstNonEmpty(*idFlag, leadingID, firstArg(fs.Args()))
	if strings.TrimSpace(id) == "" {
		fmt.Fprintln(os.Stderr, "intentguard: proposal ID is required (positional or --id)")
		return 1
	}
	if strings.TrimSpace(*approver) == "" {
		fmt.Fprintln(os.Stderr, "intentguard: --approver is required")
		return 1
	}

	repoRoot, err := resolveRepoRoot(repoFlag)
	if err != nil {
		return fail(err)
	}

	cfg, err := config.Load(repoRoot)
	if err != nil {
		return fail(err)
	}

	p, err := escalate.ApproveProposal(repoRoot, cfg, id, *approver, *note)
	if err != nil {
		return fail(err)
	}

	fmt.Fprintf(os.Stdout, "Approved proposal %s\n", p.ID)
	fmt.Fprintf(os.Stdout, "Applied proposed content to %s and re-sealed the lockfile.\n", p.TargetPath)
	return 0
}

func cmdReject(repoFlag string, args []string) int {
	fs := flag.NewFlagSet("reject", flag.ContinueOnError)
	reviewer := fs.String("reviewer", "", "reviewer name (required)")
	reason := fs.String("reason", "", "rejection reason (required)")
	idFlag := fs.String("id", "", "proposal ID")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: intentguard [--repo <dir>] reject <id> --reviewer <name> --reason <msg>")
	}

	var leadingID string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		leadingID = args[0]
		args = args[1:]
	}

	if err := fs.Parse(args); err != nil {
		return 1
	}

	id := firstNonEmpty(*idFlag, leadingID, firstArg(fs.Args()))
	if strings.TrimSpace(id) == "" {
		fmt.Fprintln(os.Stderr, "intentguard: proposal ID is required (positional or --id)")
		return 1
	}
	if strings.TrimSpace(*reviewer) == "" {
		fmt.Fprintln(os.Stderr, "intentguard: --reviewer is required")
		return 1
	}
	if strings.TrimSpace(*reason) == "" {
		fmt.Fprintln(os.Stderr, "intentguard: --reason is required")
		return 1
	}

	repoRoot, err := resolveRepoRoot(repoFlag)
	if err != nil {
		return fail(err)
	}

	cfg, err := config.Load(repoRoot)
	if err != nil {
		return fail(err)
	}

	p, err := escalate.RejectProposal(repoRoot, cfg, id, *reviewer, *reason)
	if err != nil {
		return fail(err)
	}

	fmt.Fprintf(os.Stdout, "Rejected proposal %s\n", p.ID)
	return 0
}

func cmdHook(repoFlag string, args []string) int {
	fs := flag.NewFlagSet("hook", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: intentguard [--repo <dir>] hook pre-tool-use")
	}
	if err := fs.Parse(args); err != nil {
		return 1
	}

	rest := fs.Args()
	if len(rest) == 0 || rest[0] != "pre-tool-use" {
		fmt.Fprintln(os.Stderr, "intentguard: usage: intentguard hook pre-tool-use")
		return 1
	}

	if err := hook.HandlePreToolUseWithRepo(repoFlag, os.Stdin, os.Stdout); err != nil {
		return fail(err)
	}
	return 0
}

func cmdInstallHooks(repoFlag string, args []string) int {
	fs := flag.NewFlagSet("install-hooks", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: intentguard [--repo <dir>] install-hooks")
	}
	if err := fs.Parse(args); err != nil {
		return 1
	}

	repoRoot, err := resolveRepoRoot(repoFlag)
	if err != nil {
		return fail(err)
	}

	path, err := hook.InstallGitHooks(repoRoot)
	if err != nil {
		return fail(err)
	}

	fmt.Fprintf(os.Stdout, "Installed git pre-commit hook at %s\n", path)
	return 0
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func firstArg(args []string) string {
	if len(args) > 0 {
		return args[0]
	}
	return ""
}