package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/rserva/intentguard/internal/check"
)

// Render writes the verification report to w in the requested format.
// Supported formats are "text", "json", and "markdown". An empty format is
// treated as "text".
func Render(w io.Writer, rep *check.VerifyReport, format string) error {
	if rep == nil {
		return fmt.Errorf("report: nil VerifyReport")
	}
	switch format {
	case "", "text":
		return renderText(w, rep)
	case "json":
		return renderJSON(w, rep)
	case "markdown":
		return renderMarkdown(w, rep)
	default:
		return fmt.Errorf("report: unknown format %q", format)
	}
}

func statusBadge(status string) string {
	switch status {
	case check.StatusPass:
		return "[PASS]"
	case check.StatusFail:
		return "[FAIL]"
	case check.StatusEscalate:
		return "[ESCALATE]"
	case check.StatusSkipped:
		return "[SKIP]"
	case check.StatusError:
		return "[ERROR]"
	default:
		return "[" + strings.ToUpper(status) + "]"
	}
}

func renderText(w io.Writer, rep *check.VerifyReport) error {
	var b strings.Builder
	b.WriteString("IntentGuard Verification\n")
	b.WriteString("========================\n\n")

	s := rep.Summary
	fmt.Fprintf(&b, "Total: %d  Passed: %d  Failed: %d  Escalated: %d  Skipped: %d  Errors: %d\n\n",
		s.Total, s.Passed, s.Failed, s.Escalated, s.Skipped, s.Errors)

	for _, res := range rep.Results {
		fmt.Fprintf(&b, "%s engine=%s intent=%s check=%s (%dms)\n",
			statusBadge(res.Status), res.Engine, res.IntentID, res.CheckID, res.DurationMs)
		if res.IntentTitle != "" {
			fmt.Fprintf(&b, "    %s\n", res.IntentTitle)
		}
		if res.Summary != "" {
			fmt.Fprintf(&b, "    %s\n", res.Summary)
		}
		for _, v := range res.Violations {
			if v.Line > 0 {
				fmt.Fprintf(&b, "    - %s:%d\n", v.File, v.Line)
			} else {
				fmt.Fprintf(&b, "    - %s\n", v.File)
			}
			if v.Claim != "" {
				fmt.Fprintf(&b, "        claim: %s\n", v.Claim)
			}
			if v.Evidence != "" {
				fmt.Fprintf(&b, "        evidence: %s\n", v.Evidence)
			}
		}
		b.WriteString("\n")
	}

	_, err := io.WriteString(w, b.String())
	return err
}

func renderJSON(w io.Writer, rep *check.VerifyReport) error {
	data, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	_, err = w.Write(data)
	return err
}

func renderMarkdown(w io.Writer, rep *check.VerifyReport) error {
	var b strings.Builder
	b.WriteString("# IntentGuard Verification\n\n")

	s := rep.Summary
	fmt.Fprintf(&b, "- **Total:** %d\n", s.Total)
	fmt.Fprintf(&b, "- **Passed:** %d\n", s.Passed)
	fmt.Fprintf(&b, "- **Failed:** %d\n", s.Failed)
	fmt.Fprintf(&b, "- **Escalated:** %d\n", s.Escalated)
	fmt.Fprintf(&b, "- **Skipped:** %d\n", s.Skipped)
	fmt.Fprintf(&b, "- **Errors:** %d\n\n", s.Errors)

	b.WriteString("| Status | Engine | Intent | Check | Duration (ms) | Summary |\n")
	b.WriteString("|--------|--------|--------|-------|---------------|---------|\n")
	for _, res := range rep.Results {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %d | %s |\n",
			statusBadge(res.Status), res.Engine, res.IntentID, res.CheckID, res.DurationMs, escapeMarkdown(res.Summary))
	}
	b.WriteString("\n")

	hasViolations := false
	for _, res := range rep.Results {
		if len(res.Violations) > 0 {
			hasViolations = true
			break
		}
	}
	if hasViolations {
		b.WriteString("## Violations\n\n")
		for _, res := range rep.Results {
			if len(res.Violations) == 0 {
				continue
			}
			fmt.Fprintf(&b, "### %s / %s\n\n", res.IntentID, res.CheckID)
			for _, v := range res.Violations {
				if v.Line > 0 {
					fmt.Fprintf(&b, "- `%s:%d`", v.File, v.Line)
				} else {
					fmt.Fprintf(&b, "- `%s`", v.File)
				}
				if v.Claim != "" {
					fmt.Fprintf(&b, " — %s", escapeMarkdown(v.Claim))
				}
				if v.Evidence != "" {
					fmt.Fprintf(&b, " — evidence: %s", escapeMarkdown(v.Evidence))
				}
				b.WriteString("\n")
			}
			b.WriteString("\n")
		}
	}

	_, err := io.WriteString(w, b.String())
	return err
}

func escapeMarkdown(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}