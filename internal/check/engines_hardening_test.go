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

func TestCELSumBalancedThreeLegPasses(t *testing.T) {
	ev := celcheck.New(t.TempDir())
	spec := intent.CheckSpec{
		ID:          "cel-sum-balanced",
		Description: "three-leg balanced sum equals zero",
		Expr:        "[10, 15, -25].sum() == 0",
	}

	res, err := ev.Evaluate(context.Background(), nil, spec, nil)
	if err != nil {
		t.Fatalf("Evaluate returned error: %v", err)
	}
	if res.Status != check.StatusPass {
		t.Fatalf("expected StatusPass, got %q (summary=%q)", res.Status, res.Summary)
	}
}

func TestCELSumUnbalancedThreeLegFails(t *testing.T) {
	ev := celcheck.New(t.TempDir())
	spec := intent.CheckSpec{
		ID:          "cel-sum-unbalanced",
		Description: "three-leg unbalanced sum must not equal zero",
		Expr:        "[10, 15, -20].sum() == 0",
	}

	res, err := ev.Evaluate(context.Background(), nil, spec, nil)
	if err != nil {
		t.Fatalf("Evaluate returned error: %v", err)
	}
	if res.Status != check.StatusFail {
		t.Fatalf("expected StatusFail, got %q (summary=%q)", res.Status, res.Summary)
	}
}

func TestCELHasGuardMissingTransactionsFailsNotErrors(t *testing.T) {
	ev := celcheck.New(t.TempDir())
	spec := intent.CheckSpec{
		ID:          "cel-has-guard",
		Description: "guard missing transactions with has()",
		Expr:        "has(evidence.runtime.ledger_snapshot.transactions)",
	}

	bundle := &evidence.EvidenceBundle{
		Runtime: map[string]any{
			"ledger_snapshot": map[string]any{
				"balance": 100,
			},
		},
	}

	res, err := ev.Evaluate(context.Background(), nil, spec, bundle)
	if err != nil {
		t.Fatalf("Evaluate returned error: %v", err)
	}
	if res.Status != check.StatusFail {
		t.Fatalf("expected StatusFail, got %q (summary=%q)", res.Status, res.Summary)
	}
}

func TestCELPolicyEscapingRepoRootIsRejected(t *testing.T) {
	ev := celcheck.New(t.TempDir())
	spec := intent.CheckSpec{
		ID:     "cel-policy-escape",
		Policy: "../outside.cel",
	}

	res, err := ev.Evaluate(context.Background(), nil, spec, nil)
	if err != nil {
		t.Fatalf("Evaluate returned error: %v", err)	}
	if res.Status != check.StatusError {
		t.Fatalf("expected StatusError, got %q (summary=%q)", res.Status, res.Summary)
	}
}

func TestRegoPolicyEscapingRepoRootIsRejected(t *testing.T) {
	ev := regocheck.New(t.TempDir())
	spec := intent.CheckSpec{
		ID:     "rego-policy-escape",
		Policy: "../outside.rego",
	}

	res, err := ev.Evaluate(context.Background(), nil, spec, nil)
	if err != nil {
		t.Fatalf("Evaluate returned error: %v", err)
	}
	if res.Status != check.StatusError {
		t.Fatalf("expected StatusError, got %q (summary=%q)", res.Status, res.Summary)
	}
}

func TestRegoEvaluateNilDocDoesNotPanic(t *testing.T) {
	dir := t.TempDir()
	policyRel := "policy.rego"
	policySrc := "package policy\n\ndeny contains msg if false\n"
	if err := os.WriteFile(filepath.Join(dir, policyRel), []byte(policySrc), 0o600); err != nil {
		t.Fatalf("writing policy: %v", err)
	}

	ev := regocheck.New(dir)
	spec := intent.CheckSpec{
		ID:     "rego-nil-doc",
		Policy: policyRel,
		Query:  "data.policy.deny",
	}

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("Evaluate panicked with nil doc: %v", r)
		}
	}()

	res, err := ev.Evaluate(context.Background(), nil, spec, nil)
	if err != nil {
		t.Fatalf("Evaluate returned error: %v", err)
	}
	if res.Status == "" {
		t.Fatalf("expected a non-empty status")
	}
}

func TestRegoAllowNonEmptyListPasses(t *testing.T) {
	dir := t.TempDir()
	policyRel := "allow.rego"
	policySrc := "package allow\n\nallow := [\"a\", \"b\"]\n"
	if err := os.WriteFile(filepath.Join(dir, policyRel), []byte(policySrc), 0o600); err != nil {
		t.Fatalf("writing policy: %v", err)
	}

	ev := regocheck.New(dir)
	spec := intent.CheckSpec{
		ID:     "rego-allow-nonempty",
		Policy: policyRel,
		Query:  "data.allow.allow",
	}

	res, err := ev.Evaluate(context.Background(), nil, spec, nil)
	if err != nil {
		t.Fatalf("Evaluate returned error: %v", err)
	}
	if res.Status != check.StatusPass {
		t.Fatalf("expected StatusPass, got %q (summary=%q)", res.Status, res.Summary)
	}
}

func TestRegoAllowEmptyListFails(t *testing.T) {
	dir := t.TempDir()
	policyRel := "allow_empty.rego"
	policySrc := "package allow_empty\n\nallow := []\n"
	if err := os.WriteFile(filepath.Join(dir, policyRel), []byte(policySrc), 0o600); err != nil {
		t.Fatalf("writing policy: %v", err)
	}

	ev := regocheck.New(dir)
	spec := intent.CheckSpec{
		ID:     "rego-allow-empty",
		Policy: policyRel,
		Query:  "data.allow_empty.allow",
	}

	res, err := ev.Evaluate(context.Background(), nil, spec, nil)
	if err != nil {
		t.Fatalf("Evaluate returned error: %v", err)
	}
	if res.Status != check.StatusFail {
		t.Fatalf("expected StatusFail, got %q (summary=%q)", res.Status, res.Summary)
	}
}

func TestRegoMapObjectResultIsError(t *testing.T) {
	dir := t.TempDir()
	policyRel := "map_result.rego"
	policySrc := "package map_result\n\nresult := {\"key\": \"value\"}\n"
	if err := os.WriteFile(filepath.Join(dir, policyRel), []byte(policySrc), 0o600); err != nil {
		t.Fatalf("writing policy: %v", err)
	}

	ev := regocheck.New(dir)
	spec := intent.CheckSpec{
		ID:     "rego-map-result",
		Policy: policyRel,
		Query:  "data.map_result.result",
	}

	res, err := ev.Evaluate(context.Background(), nil, spec, nil)
	if err != nil {
		t.Fatalf("Evaluate returned error: %v", err)
	}
	if res.Status != check.StatusError {
		t.Fatalf("expected StatusError, got %q (summary=%q)", res.Status, res.Summary)
	}
}

func TestAgentCommandBackendParsesProseAndFencedJSON(t *testing.T) {
	dir := t.TempDir()

	verdict := "Here is my review:\n```json\n{\"verdict\":\"pass\",\"confidence\":1,\"summary\":\"ok\"}\n```\nThanks!\n"
	if err := os.WriteFile(filepath.Join(dir, "verdict.txt"), []byte(verdict), 0o600); err != nil {
		t.Fatalf("writing verdict.txt: %v", err)
	}

	var command string
	if runtime.GOOS == "windows" {
		command = "type verdict.txt"
	} else {
		command = "cat verdict.txt"
	}

	cfg := config.AgentReviewerConfig{
		Backend:        "command",
		Command:        command,
		TimeoutSeconds: 30,
	}

	ev := agentcheck.New(dir, cfg)
	doc := &intent.IntentDoc{
		ID:      "agent-cmd-doc",
		Title:   "agent command backend",
		Kind:    "test",
		Severity: "error",
	}
	spec := intent.CheckSpec{
		ID:          "agent-cmd-check",
		Description: "parse prose plus fenced JSON verdict",
	}

	res, err := ev.Evaluate(context.Background(), doc, spec, nil)
	if err != nil {
		t.Fatalf("Evaluate returned error: %v", err)
	}
	if res.Status != check.StatusPass {
		t.Fatalf("expected StatusPass, got %q (summary=%q)", res.Status, res.Summary)
	}
	if !strings.Contains(res.Summary, "ok") {
		t.Fatalf("expected summary to contain reviewer summary %q, got %q", "ok", res.Summary)
	}
}