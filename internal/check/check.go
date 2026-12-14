package check

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/rserva/intentguard/internal/evidence"
	"github.com/rserva/intentguard/internal/intent"
)

// Canonical check result statuses.
const (
	StatusPass     = "pass"
	StatusFail     = "fail"
	StatusEscalate = "escalate"
	StatusSkipped  = "skipped"
	StatusError    = "error"
)

// Violation describes a single evidence-backed violation of an intent.
type Violation struct {
	File     string `json:"file"`
	Line     int    `json:"line"`
	Claim    string `json:"claim"`
	Evidence string `json:"evidence"`
}

// CheckResult is the outcome of evaluating a single check spec.
type CheckResult struct {
	IntentID             string      `json:"intent_id"`
	IntentTitle          string      `json:"intent_title"`
	IntentKind           string      `json:"intent_kind"`
	CheckID              string      `json:"check_id"`
	Engine               string      `json:"engine"`
	Status               string      `json:"status"`
	Severity             string      `json:"severity"`
	Summary              string      `json:"summary"`
	Violations           []Violation `json:"violations,omitempty"`
	RequiresIntentChange bool        `json:"requires_intent_change"`
	DurationMs           int64       `json:"duration_ms"`
}

// VerifySummary aggregates check result counts for a verification run.
type VerifySummary struct {
	Total     int `json:"total"`
	Passed    int `json:"passed"`
	Failed    int `json:"failed"`
	Escalated int `json:"escalated"`
	Skipped   int `json:"skipped"`
	Errors    int `json:"errors"`
}

// VerifyReport is the full output of a verification run.
type VerifyReport struct {
	Results []CheckResult `json:"results"`
	Summary VerifySummary `json:"summary"`
}

// HasFailures reports whether the run should cause a non-zero exit. A result
// with status fail, escalate, or error and severity "error" is a failure;
// warn-severity results never fail verification.
func (r *VerifyReport) HasFailures() bool {
	for _, res := range r.Results {
		if res.Severity == "warn" {
			continue
		}
		switch res.Status {
		case StatusFail, StatusEscalate, StatusError:
			return true
		}
	}
	return false
}

// Evaluator evaluates a single check spec against an evidence bundle.
type Evaluator interface {
	Evaluate(ctx context.Context, doc *intent.IntentDoc, spec intent.CheckSpec, bundle *evidence.EvidenceBundle) (CheckResult, error)
}

// Registry maps engine names ("cel", "rego", "agent") to Evaluator
// implementations. It is safe for concurrent use.
type Registry struct {
	mu         sync.RWMutex
	evaluators map[string]Evaluator
}

// NewRegistry returns an empty Registry.
func NewRegistry() *Registry {
	return &Registry{evaluators: make(map[string]Evaluator)}
}

// Register registers an evaluator for the given engine name, replacing any
// prior registration.
func (r *Registry) Register(engine string, ev Evaluator) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.evaluators[engine] = ev
}

// Get returns the evaluator registered for the given engine name.
func (r *Registry) Get(engine string) (Evaluator, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	ev, ok := r.evaluators[engine]
	return ev, ok
}

// RunOptions controls a verification run.
type RunOptions struct {
	// SkipAgent skips all agent-engine checks when true.
	SkipAgent bool
	// OnlyStatus, when non-empty, restricts evaluation to intents whose status
	// matches. When empty, only "active" intents are evaluated and draft or
	// deprecated intents are recorded as skipped.
	OnlyStatus string
}

// Runner runs all checks across intent documents using a Registry of
// evaluators.
type Runner struct {
	Registry *Registry
}

// NewRunner returns a Runner backed by the given registry.
func NewRunner(registry *Registry) *Runner {
	return &Runner{Registry: registry}
}

// RunAll evaluates every check across the given intent documents and returns
// a VerifyReport. Non-active intents (and agent checks when SkipAgent is set)
// are recorded as skipped rather than evaluated. Per-check errors are captured
// in the report as error-status results rather than aborting the run.
func (r *Runner) RunAll(ctx context.Context, docs []*intent.IntentDoc, bundle *evidence.EvidenceBundle, opts RunOptions) (*VerifyReport, error) {
	report := &VerifyReport{}
	for _, doc := range docs {
		if doc == nil {
			continue
		}
		for _, spec := range doc.Checks {
			report.Results = append(report.Results, r.runCheck(ctx, doc, spec, bundle, opts))
		}
	}
	report.Summary = summarize(report.Results)
	return report, nil
}

func (r *Runner) runCheck(ctx context.Context, doc *intent.IntentDoc, spec intent.CheckSpec, bundle *evidence.EvidenceBundle, opts RunOptions) CheckResult {
	base := CheckResult{
		IntentID:    doc.ID,
		IntentTitle: doc.Title,
		IntentKind:  doc.Kind,
		CheckID:     spec.ID,
		Engine:      spec.Engine,
		Severity:    doc.Severity,
	}

	// Skip non-matching intents.
	if opts.OnlyStatus != "" {
		if doc.Status != opts.OnlyStatus {
			base.Status = StatusSkipped
			base.Summary = fmt.Sprintf("intent status %q does not match requested status %q", doc.Status, opts.OnlyStatus)
			return base
		}
	} else if doc.Status != "active" {
		base.Status = StatusSkipped
		base.Summary = fmt.Sprintf("intent status %q is not active; skipped", doc.Status)
		return base
	}

	if opts.SkipAgent && spec.Engine == "agent" {
		base.Status = StatusSkipped
		base.Summary = "agent checks skipped by request"
		return base
	}

	ev, ok := r.Registry.Get(spec.Engine)
	if !ok {
		base.Status = StatusError
		base.Summary = fmt.Sprintf("no evaluator registered for engine %q", spec.Engine)
		return base
	}

	start := time.Now()
	res, err := ev.Evaluate(ctx, doc, spec, bundle)
	res.DurationMs = time.Since(start).Milliseconds()

	// Ensure identity fields are populated even if the evaluator left them blank.
	if res.IntentID == "" {
		res.IntentID = base.IntentID
	}
	if res.IntentTitle == "" {
		res.IntentTitle = base.IntentTitle
	}
	if res.IntentKind == "" {
		res.IntentKind = base.IntentKind
	}
	if res.CheckID == "" {
		res.CheckID = base.CheckID
	}
	if res.Engine == "" {
		res.Engine = base.Engine
	}
	if res.Severity == "" {
		res.Severity = base.Severity
	}

	if err != nil {
		res.Status = StatusError
		if res.Summary == "" {
			res.Summary = err.Error()
		}
	}
	return res
}

func summarize(results []CheckResult) VerifySummary {
	s := VerifySummary{Total: len(results)}
	for _, res := range results {
		switch res.Status {
		case StatusPass:
			s.Passed++
		case StatusFail:
			s.Failed++
		case StatusEscalate:
			s.Escalated++
		case StatusSkipped:
			s.Skipped++
		case StatusError:
			s.Errors++
		}
	}
	return s
}

// IntentToMap converts an IntentDoc into a map suitable for CEL and Rego
// evaluation, exposing intent.id, intent.kind, intent.title,
// intent.invariants, and intent.steps (along with supporting metadata).
func IntentToMap(doc *intent.IntentDoc) map[string]any {
	if doc == nil {
		return map[string]any{}
	}

	steps := make([]map[string]any, 0, len(doc.Steps))
	for _, s := range doc.Steps {
		steps = append(steps, map[string]any{
			"id":      s.ID,
			"actor":   s.Actor,
			"action":  s.Action,
			"expects": s.Expects,
		})
	}

	invariants := make([]any, 0, len(doc.Invariants))
	for _, inv := range doc.Invariants {
		invariants = append(invariants, inv)
	}

	scope := make([]any, 0, len(doc.Scope))
	for _, sc := range doc.Scope {
		scope = append(scope, sc)
	}

	owners := make([]any, 0, len(doc.Owners))
	for _, o := range doc.Owners {
		owners = append(owners, o)
	}

	return map[string]any{
		"id":         doc.ID,
		"kind":       doc.Kind,
		"title":      doc.Title,
		"status":     doc.Status,
		"severity":   doc.Severity,
		"owners":     owners,
		"scope":      scope,
		"invariants": invariants,
		"steps":      steps,
		"body":       doc.Body,
		"file_path":  doc.FilePath,
	}
}