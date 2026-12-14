package regocheck

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/rserva/intentguard/internal/check"
	"github.com/rserva/intentguard/internal/evidence"
	"github.com/rserva/intentguard/internal/intent"
	"github.com/open-policy-agent/opa/v1/rego"
)

// Evaluator evaluates Rego policy checks against an evidence bundle.
type Evaluator struct {
	RepoRoot string
}

// New returns a new Evaluator rooted at repoRoot.
func New(repoRoot string) *Evaluator {
	return &Evaluator{RepoRoot: repoRoot}
}

var packageRe = regexp.MustCompile(`(?m)^package\s+([\w.]+)`)

// Evaluate runs the Rego policy specified in spec against the evidence bundle.
func (e *Evaluator) Evaluate(ctx context.Context, doc *intent.IntentDoc, spec intent.CheckSpec, bundle *evidence.EvidenceBundle) (check.CheckResult, error) {
	result := check.CheckResult{
		IntentID:    doc.ID,
		IntentTitle: doc.Title,
		IntentKind:  doc.Kind,
		CheckID:     spec.ID,
		Engine:      "rego",
		Severity:    doc.Severity,
	}

	policyPath := filepath.Join(e.RepoRoot, spec.Policy)
	policySource, err := os.ReadFile(policyPath)
	if err != nil {
		result.Status = check.StatusError
		result.Summary = fmt.Sprintf("failed to read policy file %s: %v", policyPath, err)
		return result, nil
	}

	query := spec.Query
	if query == "" {
		pkg := detectPackage(string(policySource))
		if pkg == "" {
			result.Status = check.StatusError
			result.Summary = "could not detect package name in policy file and no query specified"
			return result, nil
		}
		query = "data." + pkg + ".deny"
	}

	input := map[string]any{
		"evidence": bundle.ToMap(),
		"intent":   check.IntentToMap(doc),
	}

	r := rego.New(
		rego.Query(query),
		rego.Module(spec.Policy, string(policySource)),
		rego.Input(input),
	)

	prepared, err := r.PrepareForEval(ctx)
	if err != nil {
		result.Status = check.StatusError
		result.Summary = fmt.Sprintf("failed to prepare rego evaluation: %v", err)
		return result, nil
	}

	rs, err := prepared.Eval(ctx)
	if err != nil {
		result.Status = check.StatusError
		result.Summary = fmt.Sprintf("rego evaluation failed: %v", err)
		return result, nil
	}

	isDeny := strings.HasSuffix(query, ".deny")
	isAllow := strings.HasSuffix(query, ".allow")

	if len(rs) == 0 || len(rs[0].Expressions) == 0 {
		if isAllow {
			result.Status = check.StatusFail
			result.Summary = "allow query returned no result (access denied)"
		} else {
			result.Status = check.StatusPass
			result.Summary = "policy produced no violations"
		}
		return result, nil
	}

	val := rs[0].Expressions[0].Value

	switch v := val.(type) {
	case bool:
		if isDeny {
			if v {
				result.Status = check.StatusFail
				result.Summary = "policy denied the request"
			} else {
				result.Status = check.StatusPass
				result.Summary = "policy allowed the request"
			}
		} else {
			if v {
				result.Status = check.StatusPass
				result.Summary = "policy check passed"
			} else {
				result.Status = check.StatusFail
				result.Summary = "policy check failed"
			}
		}
	case []any:
		if len(v) == 0 {
			result.Status = check.StatusPass
			result.Summary = "policy produced no violations"
		} else {
			result.Status = check.StatusFail
			result.Summary = fmt.Sprintf("policy produced %d violation(s)", len(v))
			for _, item := range v {
				violation := parseViolation(item)
				result.Violations = append(result.Violations, violation)
			}
		}
	default:
		result.Status = check.StatusFail
		result.Summary = fmt.Sprintf("unexpected policy result type: %T", val)
	}

	return result, nil
}

func detectPackage(source string) string {
	matches := packageRe.FindStringSubmatch(source)
	if len(matches) >= 2 {
		return matches[1]
	}
	return ""
}

func parseViolation(item any) check.Violation {
	switch v := item.(type) {
	case map[string]any:
		violation := check.Violation{}
		if s, ok := v["claim"].(string); ok {
			violation.Claim = s
		} else if s, ok := v["msg"].(string); ok {
			violation.Claim = s
		}
		if s, ok := v["file"].(string); ok {
			violation.File = s
		}
		if f, ok := v["line"]; ok {
			switch n := f.(type) {
			case int:
				violation.Line = n
			case int64:
				violation.Line = int(n)
			case float64:
				violation.Line = int(n)
			case json.Number:
				if i, err := n.Int64(); err == nil {
					violation.Line = int(i)
				}
			}
		}
		if s, ok := v["evidence"].(string); ok {
			violation.Evidence = s
		}
		return violation
	case string:
		return check.Violation{Claim: v}
	default:
		return check.Violation{Claim: fmt.Sprintf("%v", item)}
	}
}