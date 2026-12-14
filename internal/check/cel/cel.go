package celcheck

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/common/types/traits"

	"github.com/rserva/intentguard/internal/check"
	"github.com/rserva/intentguard/internal/config"
	"github.com/rserva/intentguard/internal/evidence"
	"github.com/rserva/intentguard/internal/intent"
)

// EngineName is the registry key used for CEL-backed checks.
const EngineName = "cel"

// Evaluator evaluates CEL expressions against an evidence bundle and an
// intent document. Expressions may be supplied inline via CheckSpec.Expr or
// loaded from a policy file relative to RepoRoot via CheckSpec.Policy.
type Evaluator struct {
	// RepoRoot is the repository root used to resolve policy file paths.
	RepoRoot string
}

// New returns an Evaluator rooted at the given repository path.
func New(repoRoot string) *Evaluator {
	return &Evaluator{RepoRoot: repoRoot}
}

// Evaluate compiles and runs the CEL expression described by spec.
//
// The CEL environment exposes two dynamic variables:
//
//	evidence -> the normalized evidence bundle map
//	intent   -> the intent document map
//
// A boolean result maps directly to pass/fail. A list result passes when
// empty and fails with one violation per element when non-empty. Any other
// result type is reported as an error.
func (e *Evaluator) Evaluate(ctx context.Context, doc *intent.IntentDoc, spec intent.CheckSpec, bundle *evidence.EvidenceBundle) (check.CheckResult, error) {
	res := check.CheckResult{
		Engine:  EngineName,
		CheckID: spec.ID,
	}
	if doc != nil {
		res.IntentID = doc.ID
		res.IntentTitle = doc.Title
		res.IntentKind = doc.Kind
		if res.Severity == "" {
			res.Severity = doc.Severity
		}
	}
	if res.Severity == "" {
		res.Severity = "error"
	}

	expr, source, err := e.resolveExpression(spec)
	if err != nil {
		res.Status = check.StatusError
		res.Summary = err.Error()
		return res, nil
	}

	env, err := cel.NewEnv(
		cel.Variable("evidence", cel.DynType),
		cel.Variable("intent", cel.DynType),
		cel.CrossTypeNumericComparisons(true),
		cel.Function("sum",
			cel.MemberOverload("list_dyn_sum",
				[]*cel.Type{cel.ListType(cel.DynType)},
				cel.IntType,
				cel.UnaryBinding(func(lhs ref.Val) ref.Val {
					lister, ok := lhs.(traits.Lister)
					if !ok {
						return types.NewErr("sum() requires a list, got %T", lhs)
					}
					var total int64
					it := lister.Iterator()
					for it.HasNext() == types.True {
						elem := it.Next()
						switch v := elem.(type) {
						case types.Int:
							total += int64(v)
						case types.Uint:
							total += int64(v)
						case types.Double:
							if float64(int64(v)) != float64(v) {
								return types.NewErr("sum() requires integer elements, got fractional %v", v)
							}
							total += int64(v)
						default:
							return types.NewErr("sum() requires numeric elements, got %T", elem)
						}
					}
					return types.Int(total)
				}),
			),
		),
	)
	if err != nil {
		res.Status = check.StatusError
		res.Summary = fmt.Sprintf("creating CEL environment: %v", err)
		return res, nil
	}

	ast, issues := env.Compile(expr)
	if issues != nil && issues.Err() != nil {
		res.Status = check.StatusError
		res.Summary = fmt.Sprintf("compiling CEL expression from %s: %v", source, issues.Err())
		return res, nil
	}

	prg, err := env.Program(ast)
	if err != nil {
		res.Status = check.StatusError
		res.Summary = fmt.Sprintf("creating CEL program from %s: %v", source, err)
		return res, nil
	}

	if err := ctx.Err(); err != nil {
		res.Status = check.StatusError
		res.Summary = fmt.Sprintf("evaluation cancelled: %v", err)
		return res, nil
	}

	evidenceMap := map[string]any{}
	if bundle != nil {
		evidenceMap = bundle.ToMap()
	}

	vars := map[string]any{
		"evidence": evidenceMap,
		"intent":   check.IntentToMap(doc),
	}

	out, _, evalErr := prg.Eval(vars)
	if evalErr != nil {
		res.Status = check.StatusError
		res.Summary = fmt.Sprintf("evaluating CEL expression from %s: %v", source, evalErr)
		return res, nil
	}
	if out == nil {
		res.Status = check.StatusError
		res.Summary = fmt.Sprintf("CEL expression from %s produced no value", source)
		return res, nil
	}

	claim := spec.Description
	if strings.TrimSpace(claim) == "" {
		claim = "CEL expression evaluated to false"
	}
	file := violationFile(doc, spec)

	switch v := out.Value().(type) {
	case bool:
		if v {
			res.Status = check.StatusPass
			res.Summary = "CEL expression evaluated to true"
			return res, nil
		}
		res.Status = check.StatusFail
		res.Summary = "CEL expression evaluated to false"
		res.Violations = []check.Violation{{
			File:     file,
			Line:     0,
			Claim:    claim,
			Evidence: fmt.Sprintf("CEL expression from %s evaluated to false", source),
		}}
		return res, nil

	case []any:
		return e.listResult(res, v, source, claim, file), nil

	case []string:
		return e.listResult(res, toAnySlice(v), source, claim, file), nil

	case []ref.Val:
		items := make([]any, 0, len(v))
		for _, item := range v {
			items = append(items, item)
		}
		return e.listResult(res, items, source, claim, file), nil

	default:
		if rv := reflect.ValueOf(v); rv.Kind() == reflect.Slice || rv.Kind() == reflect.Array {
			items := make([]any, 0, rv.Len())
			for i := 0; i < rv.Len(); i++ {
				items = append(items, rv.Index(i).Interface())
			}
			return e.listResult(res, items, source, claim, file), nil
		}
		res.Status = check.StatusError
		res.Summary = fmt.Sprintf("CEL expression from %s returned unsupported type %T", source, v)
		return res, nil
	}
}

// listResult applies the "empty list passes, non-empty list fails" rule.
func (e *Evaluator) listResult(res check.CheckResult, items []any, source, claim, file string) check.CheckResult {
	if len(items) == 0 {
		res.Status = check.StatusPass
		res.Summary = "CEL expression returned an empty list"
		return res
	}

	violations := make([]check.Violation, 0, len(items))
	for _, item := range items {
		violations = append(violations, check.Violation{
			File:     file,
			Line:     0,
			Claim:    claim,
			Evidence: fmt.Sprintf("%v", item),
		})
	}

	res.Status = check.StatusFail
	res.Summary = fmt.Sprintf("CEL expression from %s reported %d violation(s)", source, len(violations))
	res.Violations = violations
	return res
}

// resolveExpression returns the CEL source text and a human-readable source
// label. Inline expressions take precedence over policy files. Policy files
// are always resolved relative to RepoRoot and must not escape it.
func (e *Evaluator) resolveExpression(spec intent.CheckSpec) (string, string, error) {
	if strings.TrimSpace(spec.Expr) != "" {
		return stripHashComments(spec.Expr), "spec.expr", nil
	}

	if strings.TrimSpace(spec.Policy) == "" {
		return "", "", fmt.Errorf("cel check %q: neither expr nor policy is set", spec.ID)
	}

	policyRef := filepath.ToSlash(strings.TrimSpace(spec.Policy))
	if filepath.IsAbs(spec.Policy) {
		return "", "", fmt.Errorf("cel check %q: policy %s must be a repo-relative path", spec.ID, spec.Policy)
	}
	if policyRef == ".." || strings.HasPrefix(policyRef, "../") {
		return "", "", fmt.Errorf("cel check %q: policy %s escapes the repository root", spec.ID, spec.Policy)
	}

	policyPath := filepath.FromSlash(policyRef)
	if e.RepoRoot != "" {
		rel, ok := config.NormalizeRelPath(e.RepoRoot, spec.Policy)
		if !ok {
			return "", "", fmt.Errorf("cel check %q: policy %s escapes the repository root %s", spec.ID, spec.Policy, e.RepoRoot)
		}
		if rel == "" || rel == "." {
			return "", "", fmt.Errorf("cel check %q: policy %s does not name a file inside the repository", spec.ID, spec.Policy)
		}
		policyPath = filepath.Join(e.RepoRoot, filepath.FromSlash(rel))
	}

	data, err := os.ReadFile(policyPath)
	if err != nil {
		return "", "", fmt.Errorf("cel check %q: reading policy %s: %w", spec.ID, spec.Policy, err)
	}

	return stripHashComments(string(data)), spec.Policy, nil
}

// stripHashComments removes lines whose first non-space character is '#'.
// CEL's native '//' comments are preserved untouched.
func stripHashComments(src string) string {
	lines := strings.Split(src, "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

// violationFile prefers the intent document path, falling back to the policy.
func violationFile(doc *intent.IntentDoc, spec intent.CheckSpec) string {
	if doc != nil && strings.TrimSpace(doc.FilePath) != "" {
		return filepath.ToSlash(doc.FilePath)
	}
	if strings.TrimSpace(spec.Policy) != "" {
		return filepath.ToSlash(spec.Policy)
	}
	return ""
}

func toAnySlice(in []string) []any {
	out := make([]any, 0, len(in))
	for _, s := range in {
		out = append(out, s)
	}
	return out
}