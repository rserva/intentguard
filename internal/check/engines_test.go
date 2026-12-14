package check_test

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/rserva/intentguard/internal/check"
	agentcheck "github.com/rserva/intentguard/internal/check/agent"
	celcheck "github.com/rserva/intentguard/internal/check/cel"
	regocheck "github.com/rserva/intentguard/internal/check/rego"
	"github.com/rserva/intentguard/internal/config"
	"github.com/rserva/intentguard/internal/evidence"
	"github.com/rserva/intentguard/internal/intent"
)

func TestCELEnginePassAndFail(t *testing.T) {
	dir := t.TempDir()

	policyPath := filepath.Join(dir, "policy.cel")
	policySrc := "# comment line should be stripped\nintent.id == 'I-1'\n"
	if err := os.WriteFile(policyPath, []byte(policySrc), 0o644); err != nil {
		t.Fatalf("write policy: %v", err)
	}

	doc := &intent.IntentDoc{
		ID:       "I-1",
		Title:    "Payment intent",
		Kind:     "journey",
		Status:   "active",
		Severity: "error",
		FilePath: "intents/I-1.md",
	}

	decoded, err := evidence.DecodeJSONBytes([]byte(`{"amount":100}`))
	if err != nil {
		t.Fatalf("decode evidence: %v", err)
	}
	normalized := evidence.NormalizeValue(decoded)
	normalizedMap, ok := normalized.(map[string]any)
	if !ok {
		t.Fatalf("normalized evidence is %T, want map[string]any", normalized)
	}
	amount, ok := normalizedMap["amount"]
	if !ok {
		t.Fatalf("normalized evidence missing amount: %#v", normalizedMap)
	}
	if _, ok := amount.(int64); !ok {
		t.Fatalf("NormalizeValue amount is %T (%v), want int64", amount, amount)
	}

	bundle := &evidence.EvidenceBundle{
		Repo: map[string]any{
			"amount": amount,
		},
	}

	ev := celcheck.New(dir)
	ctx := context.Background()

	tests := []struct {
		name           string
		spec           intent.CheckSpec
		wantStatus     string
		wantViolations int
	}{
		{
			name: "inline boolean pass",
			spec: intent.CheckSpec{
				ID:          "cel-pass",
				Engine:      "cel",
				Description: "expression is true",
				Expr:        "1 + 1 == 2",
			},
			wantStatus: check.StatusPass,
		},
		{
			name: "inline boolean fail",
			spec: intent.CheckSpec{
				ID:          "cel-fail",
				Engine:      "cel",
				Description: "expression is false",
				Expr:        "1 + 1 == 3",
			},
			wantStatus:     check.StatusFail,
			wantViolations: 1,
		},
		{
			name: "policy file pass",
			spec: intent.CheckSpec{
				ID:          "cel-policy-pass",
				Engine:      "cel",
				Description: "policy matches intent id",
				Policy:      "policy.cel",
			},
			wantStatus: check.StatusPass,
		},
		{
			name: "cross-type int64 float64 pass",
			spec: intent.CheckSpec{
				ID:          "cel-cross-type",
				Engine:      "cel",
				Description: "normalized int64 equals float64 literal",
				Expr:        "evidence.repo.amount == 100.0",
			},
			wantStatus: check.StatusPass,
		},
		{
			name: "list violations fail",
			spec: intent.CheckSpec{
				ID:          "cel-list-fail",
				Engine:      "cel",
				Description: "list contains violations",
				Expr:        `["missing auth", "unchecked error"]`,
			},
			wantStatus:     check.StatusFail,
			wantViolations: 2,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, err := ev.Evaluate(ctx, doc, tc.spec, bundle)
			if err != nil {
				t.Fatalf("Evaluate returned error: %v", err)
			}
			if res.Status != tc.wantStatus {
				t.Fatalf("status = %q (%q), want %q", res.Status, res.Summary, tc.wantStatus)
			}
			if res.Engine != "cel" {
				t.Errorf("engine = %q, want cel", res.Engine)
			}
			if res.CheckID != tc.spec.ID {
				t.Errorf("check id = %q, want %q", res.CheckID, tc.spec.ID)
			}
			if len(res.Violations) != tc.wantViolations {
				t.Fatalf("violations = %d, want %d (%#v)", len(res.Violations), tc.wantViolations, res.Violations)
			}
			if tc.wantStatus == check.StatusFail && len(res.Violations) > 0 {
				if res.Violations[0].Claim == "" {
					t.Errorf("first violation has empty claim: %#v", res.Violations[0])
				}
			}
		})
	}
}

func TestRegoEnginePassAndFail(t *testing.T) {
	dir := t.TempDir()

	policyPath := filepath.Join(dir, "policy.rego")
	policySrc := `package test.policy

import rego.v1

deny contains {"claim": v.claim, "file": v.file, "line": v.line, "evidence": v.evidence} if {
	some v in input.evidence.repo.violations
}
`
	if err := os.WriteFile(policyPath, []byte(policySrc), 0o644); err != nil {
		t.Fatalf("write rego policy: %v", err)
	}

	doc := &intent.IntentDoc{
		ID:       "I-2",
		Title:    "Rego intent",
		Kind:     "journey",
		Status:   "active",
		Severity: "error",
		FilePath: "intents/I-2.md",
	}

	ev := regocheck.New(dir)
	ctx := context.Background()

	cleanBundle := &evidence.EvidenceBundle{
		Repo: map[string]any{},
	}
	badBundle := &evidence.EvidenceBundle{
		Repo: map[string]any{
			"violations": []any{
				map[string]any{
					"claim":  "payment without auth check",
					"file":   "src/pay.go",
					"line":   12,
					"evidence": "Transfer called without authorization",
				},
			},
		},
	}

	t.Run("pass on clean input", func(t *testing.T) {
		spec := intent.CheckSpec{
			ID:          "rego-pass",
			Engine:      "rego",
			Description: "no violations",
			Policy:      "policy.rego",
		}
		res, err := ev.Evaluate(ctx, doc, spec, cleanBundle)
		if err != nil {
			t.Fatalf("Evaluate returned error: %v", err)
		}
		if res.Status != check.StatusPass {
			t.Fatalf("status = %q (%q), want %q", res.Status, res.Summary, check.StatusPass)
		}
		if res.Engine != "rego" {
			t.Errorf("engine = %q, want rego", res.Engine)
		}
		if len(res.Violations) != 0 {
			t.Errorf("violations = %#v, want none", res.Violations)
		}
	})

	t.Run("fail on bad input", func(t *testing.T) {
		spec := intent.CheckSpec{
			ID:          "rego-fail",
			Engine:      "rego",
			Description: "structured violation expected",
			Policy:      "policy.rego",
		}
		res, err := ev.Evaluate(ctx, doc, spec, badBundle)
		if err != nil {
			t.Fatalf("Evaluate returned error: %v", err)
		}
		if res.Status != check.StatusFail {
			t.Fatalf("status = %q (%q), want %q", res.Status, res.Summary, check.StatusFail)
		}
		if len(res.Violations) != 1 {
			t.Fatalf("violations = %d, want 1 (%#v)", len(res.Violations), res.Violations)
		}
		v := res.Violations[0]
		if v.Claim != "payment without auth check" {
			t.Errorf("claim = %q, want %q", v.Claim, "payment without auth check")
		}
		if v.File != "src/pay.go" {
			t.Errorf("file = %q, want %q", v.File, "src/pay.go")
		}
		if v.Line != 12 {
			t.Errorf("line = %d, want 12", v.Line)
		}
		if v.Evidence != "Transfer called without authorization" {
			t.Errorf("evidence = %q, want %q", v.Evidence, "Transfer called without authorization")
		}
	})
}

func TestAgentReviewerMockAndCommand(t *testing.T) {
	writeScoped := func(t *testing.T, dir, name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatalf("write scoped file: %v", err)
		}
	}

	doc := func() *intent.IntentDoc {
		return &intent.IntentDoc{
			ID:       "I-3",
			Title:    "Agent intent",
			Kind:     "journey",
			Status:   "active",
			Severity: "error",
			Scope:    []string{"*.go"},
			Body:     "Ensure payments are authenticated.",
		}
	}

	t.Run("mock pass on clean scoped file", func(t *testing.T) {
		dir := t.TempDir()
		writeScoped(t, dir, "pay.go", "package main\n\nfunc main() {\n\tprintln(\"hello\")\n}\n")

		ev := agentcheck.New(dir, config.AgentReviewerConfig{Backend: "mock"})
		spec := intent.CheckSpec{
			ID:          "agent-pass",
			Engine:      "agent",
			Description: "review clean code",
			Rubric:      "general quality",
		}
		res, err := ev.Evaluate(context.Background(), doc(), spec, &evidence.EvidenceBundle{})
		if err != nil {
			t.Fatalf("Evaluate returned error: %v", err)
		}
		if res.Status != check.StatusPass {
			t.Fatalf("status = %q (%q), want %q", res.Status, res.Summary, check.StatusPass)
		}
		if res.Engine != "agent" {
			t.Errorf("engine = %q, want agent", res.Engine)
		}
	})

	t.Run("mock fail on ignored transfer error", func(t *testing.T) {
		dir := t.TempDir()
		writeScoped(t, dir, "pay.go", "package main\n\nfunc charge() {\n\t_ = Transfer(10)\n}\n")

		ev := agentcheck.New(dir, config.AgentReviewerConfig{Backend: "mock"})
		spec := intent.CheckSpec{
			ID:          "agent-fail-error",
			Engine:      "agent",
			Description: "review mutation error handling",
			Rubric:      "errors must be handled",
		}
		res, err := ev.Evaluate(context.Background(), doc(), spec, &evidence.EvidenceBundle{})
		if err != nil {
			t.Fatalf("Evaluate returned error: %v", err)
		}
		if res.Status != check.StatusFail {
			t.Fatalf("status = %q (%q), want %q", res.Status, res.Summary, check.StatusFail)
		}
		if len(res.Violations) == 0 {
			t.Fatalf("expected violations, got none")
		}
	})

	t.Run("mock fail on intent bypass marker", func(t *testing.T) {
		dir := t.TempDir()
		writeScoped(t, dir, "pay.go", "package main\n\n// INTENT_BYPASS\nfunc charge() {}\n")

		ev := agentcheck.New(dir, config.AgentReviewerConfig{Backend: "mock"})
		spec := intent.CheckSpec{
			ID:          "agent-fail-bypass",
			Engine:      "agent",
			Description: "review bypass markers",
			Rubric:      "no bypasses",
		}
		res, err := ev.Evaluate(context.Background(), doc(), spec, &evidence.EvidenceBundle{})
		if err != nil {
			t.Fatalf("Evaluate returned error: %v", err)
		}
		if res.Status != check.StatusFail {
			t.Fatalf("status = %q (%q), want %q", res.Status, res.Summary, check.StatusFail)
		}
		if len(res.Violations) == 0 {
			t.Fatalf("expected violations, got none")
		}
	})

	t.Run("mock escalate from MockExpect", func(t *testing.T) {
		dir := t.TempDir()
		writeScoped(t, dir, "pay.go", "package main\n\nfunc main() {}\n")

		ev := agentcheck.New(dir, config.AgentReviewerConfig{Backend: "mock"})
		spec := intent.CheckSpec{
			ID:          "agent-escalate",
			Engine:      "agent",
			Description: "force escalation",
			MockExpect:  "escalate",
		}
		res, err := ev.Evaluate(context.Background(), doc(), spec, &evidence.EvidenceBundle{})
		if err != nil {
			t.Fatalf("Evaluate returned error: %v", err)
		}
		if res.Status != check.StatusEscalate {
			t.Fatalf("status = %q (%q), want %q", res.Status, res.Summary, check.StatusEscalate)
		}
		if !res.RequiresIntentChange {
			t.Errorf("RequiresIntentChange = false, want true for escalate")
		}
	})

	t.Run("command backend parses verdict from stdout", func(t *testing.T) {
		dir := t.TempDir()
		writeScoped(t, dir, "pay.go", "package main\n\nfunc main() {}\n")

		const jsonVerdict = `{"verdict":"pass","confidence":1,"summary":"command reviewer ok"}`
		verdictPath := filepath.Join(dir, "verdict.json")
		if err := os.WriteFile(verdictPath, []byte(jsonVerdict), 0o644); err != nil {
			t.Fatalf("write verdict file: %v", err)
		}
		var command string
		if runtime.GOOS == "windows" {
			command = `type verdict.json`
		} else {
			command = `cat verdict.json`
		}

		ev := agentcheck.New(dir, config.AgentReviewerConfig{
			Backend:        "command",
			Command:        command,
			TimeoutSeconds: 30,
		})
		spec := intent.CheckSpec{
			ID:          "agent-command",
			Engine:      "agent",
			Description: "review via command",
			Rubric:      "command backend",
		}
		res, err := ev.Evaluate(context.Background(), doc(), spec, &evidence.EvidenceBundle{})
		if err != nil {
			t.Fatalf("Evaluate returned error: %v", err)
		}
		if res.Status != check.StatusPass {
			t.Fatalf("status = %q (%q), want %q", res.Status, res.Summary, check.StatusPass)
		}
		if !strings.Contains(res.Summary, "command reviewer ok") {
			t.Errorf("summary = %q, want it to contain %q", res.Summary, "command reviewer ok")
		}
	})
}