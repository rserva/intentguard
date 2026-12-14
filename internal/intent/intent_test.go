package intent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseFile_ValidMarkdown(t *testing.T) {
	dir := t.TempDir()
	content := `---
kind: journey
id: journey-checkout
title: Checkout Journey
status: draft
severity: warn
owners:
  - alice
  - bob
scope:
  - checkout
invariants:
  - inv-payment
steps:
  - id: s1
    actor: shopper
    action: add-to-cart
    expects: cart-updated
  - id: s2
    actor: shopper
    action: checkout
    expects: order-created
checks:
  - id: c1
    engine: cel
    expr: "response.status == 200"
    description: HTTP 200
  - id: c2
    engine: agent
    rubric: "the flow feels smooth"
---
## Overview

This journey covers checkout.
`
	filePath := filepath.Join(dir, "journey-checkout.md")
	if err := os.WriteFile(filePath, []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	doc, err := ParseFile(dir, filePath)
	if err != nil {
		t.Fatalf("ParseFile returned error: %v", err)
	}

	if doc.Kind != "journey" {
		t.Errorf("Kind = %q, want journey", doc.Kind)
	}
	if doc.ID != "journey-checkout" {
		t.Errorf("ID = %q, want journey-checkout", doc.ID)
	}
	if doc.Title != "Checkout Journey" {
		t.Errorf("Title = %q, want Checkout Journey", doc.Title)
	}
	if doc.Status != "draft" {
		t.Errorf("Status = %q, want draft", doc.Status)
	}
	if doc.Severity != "warn" {
		t.Errorf("Severity = %q, want warn", doc.Severity)
	}
	if !reflect.DeepEqual(doc.Owners, []string{"alice", "bob"}) {
		t.Errorf("Owners = %v, want [alice bob]", doc.Owners)
	}
	if !reflect.DeepEqual(doc.Scope, []string{"checkout"}) {
		t.Errorf("Scope = %v, want [checkout]", doc.Scope)
	}
	if !reflect.DeepEqual(doc.Invariants, []string{"inv-payment"}) {
		t.Errorf("Invariants = %v, want [inv-payment]", doc.Invariants)
	}
	if len(doc.Steps) != 2 {
		t.Fatalf("len(Steps) = %d, want 2", len(doc.Steps))
	}
	if doc.Steps[0].ID != "s1" || doc.Steps[0].Actor != "shopper" || doc.Steps[0].Action != "add-to-cart" || doc.Steps[0].Expects != "cart-updated" {
		t.Errorf("Steps[0] = %+v, want s1/shopper/add-to-cart/cart-updated", doc.Steps[0])
	}
	if doc.Steps[1].ID != "s2" || doc.Steps[1].Action != "checkout" {
		t.Errorf("Steps[1] = %+v, want s2/.../checkout/...", doc.Steps[1])
	}
	if len(doc.Checks) != 2 {
		t.Fatalf("len(Checks) = %d, want 2", len(doc.Checks))
	}
	if doc.Checks[0].ID != "c1" || doc.Checks[0].Engine != "cel" || doc.Checks[0].Expr != "response.status == 200" {
		t.Errorf("Checks[0] = %+v, want c1/cel/expr", doc.Checks[0])
	}
	if doc.Checks[1].ID != "c2" || doc.Checks[1].Engine != "agent" || doc.Checks[1].Rubric != "the flow feels smooth" {
		t.Errorf("Checks[1] = %+v, want c2/agent/rubric", doc.Checks[1])
	}
	if !strings.Contains(doc.Body, "This journey covers checkout.") {
		t.Errorf("Body = %q, want it to contain %q", doc.Body, "This journey covers checkout.")
	}
	if doc.FilePath != "journey-checkout.md" {
		t.Errorf("FilePath = %q, want journey-checkout.md", doc.FilePath)
	}
}

func TestParseFile_CRLF(t *testing.T) {
	dir := t.TempDir()
	content := "---\r\nkind: invariant\r\nid: inv-crlf\r\n---\r\nBody text.\r\n"
	filePath := filepath.Join(dir, "inv-crlf.md")
	if err := os.WriteFile(filePath, []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	doc, err := ParseFile(dir, filePath)
	if err != nil {
		t.Fatalf("ParseFile returned error: %v", err)
	}
	if doc.Kind != "invariant" {
		t.Errorf("Kind = %q, want invariant", doc.Kind)
	}
	if doc.ID != "inv-crlf" {
		t.Errorf("ID = %q, want inv-crlf", doc.ID)
	}
	if doc.Body != "Body text." {
		t.Errorf("Body = %q, want %q", doc.Body, "Body text.")
	}
}

func TestParseFile_Defaults(t *testing.T) {
	dir := t.TempDir()
	content := "---\nkind: invariant\nid: inv-min\ntitle: Minimal\n---\nbody\n"
	filePath := filepath.Join(dir, "inv-min.md")
	if err := os.WriteFile(filePath, []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	doc, err := ParseFile(dir, filePath)
	if err != nil {
		t.Fatalf("ParseFile returned error: %v", err)
	}
	if doc.Severity != "error" {
		t.Errorf("default Severity = %q, want error", doc.Severity)
	}
	if doc.Status != "active" {
		t.Errorf("default Status = %q, want active", doc.Status)
	}
}

func TestParseFile_MissingFrontmatter(t *testing.T) {
	dir := t.TempDir()
	filePath := filepath.Join(dir, "bad.md")
	if err := os.WriteFile(filePath, []byte("no frontmatter here\n"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := ParseFile(dir, filePath); err == nil {
		t.Fatal("expected error for missing frontmatter, got nil")
	}
}

func TestParseFile_UnterminatedFrontmatter(t *testing.T) {
	dir := t.TempDir()
	filePath := filepath.Join(dir, "bad.md")
	if err := os.WriteFile(filePath, []byte("---\nkind: invariant\nid: x\n"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := ParseFile(dir, filePath); err == nil {
		t.Fatal("expected error for unterminated frontmatter, got nil")
	}
}

func TestLoadAll(t *testing.T) {
	repoRoot := t.TempDir()
	intentsDir := filepath.Join(repoRoot, "intents")
	if err := os.MkdirAll(intentsDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	writeIntent := func(name, id string) {
		content := "---\nkind: invariant\nid: " + id + "\ntitle: " + id + "\n---\nbody for " + id + "\n"
		if err := os.WriteFile(filepath.Join(intentsDir, name), []byte(content), 0o644); err != nil {
			t.Fatalf("WriteFile %s: %v", name, err)
		}
	}
	writeIntent("zeta.md", "zeta-intent")
	writeIntent("alpha.md", "alpha-intent")

	if err := os.WriteFile(filepath.Join(intentsDir, "README.md"), []byte("# readme\n"), 0o644); err != nil {
		t.Fatalf("WriteFile README: %v", err)
	}
	if err := os.WriteFile(filepath.Join(intentsDir, "notes.txt"), []byte("ignore\n"), 0o644); err != nil {
		t.Fatalf("WriteFile notes: %v", err)
	}

	sub := filepath.Join(intentsDir, "nested")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatalf("MkdirAll nested: %v", err)
	}
	writeIntent(filepath.Join("nested", "mid.md"), "mid-intent")

	docs, err := LoadAll(repoRoot, "intents")
	if err != nil {
		t.Fatalf("LoadAll returned error: %v", err)
	}
	if len(docs) != 3 {
		t.Fatalf("len(docs) = %d, want 3", len(docs))
	}
	wantIDs := []string{"alpha-intent", "mid-intent", "zeta-intent"}
	for i, want := range wantIDs {
		if docs[i].ID != want {
			t.Errorf("docs[%d].ID = %q, want %q", i, docs[i].ID, want)
		}
	}
}

func TestValidateAll_RejectsRelativeTraversalPolicyPath(t *testing.T) {
	repoRoot := t.TempDir()
	doc := &IntentDoc{
		Kind:     "invariant",
		ID:       "inv-1",
		Title:    "Traversal",
		Status:   "active",
		Severity: "error",
		Checks: []CheckSpec{
			{ID: "c1", Engine: "cel", Policy: "../escape.cel"},
		},
	}
	err := ValidateAll(repoRoot, []*IntentDoc{doc})
	if err == nil {
		t.Fatal("expected error for relative traversal policy path ../escape.cel, got nil")
	}
	t.Logf("got expected error: %v", err)
}

func TestValidateAll_RejectsAbsolutePolicyPath(t *testing.T) {
	repoRoot := t.TempDir()
	absPolicy := filepath.Join(t.TempDir(), "abs.cel")
	doc := &IntentDoc{
		Kind:     "invariant",
		ID:       "inv-1",
		Title:    "Absolute",
		Status:   "active",
		Severity: "error",
		Checks: []CheckSpec{
			{ID: "c1", Engine: "cel", Policy: absPolicy},
		},
	}
	err := ValidateAll(repoRoot, []*IntentDoc{doc})
	if err == nil {
		t.Fatalf("expected error for absolute policy path %q, got nil", absPolicy)
	}
	t.Logf("got expected error: %v", err)
}

func TestValidateAll_ValidDocs(t *testing.T) {
	repoRoot := t.TempDir()
	policyDir := filepath.Join(repoRoot, "policies")
	if err := os.MkdirAll(policyDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(filepath.Join(policyDir, "rule.cel"), []byte("true"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	inv := &IntentDoc{
		Kind:     "invariant",
		ID:       "inv-1",
		Title:    "Invariant",
		Status:   "active",
		Severity: "error",
	}
	journey := &IntentDoc{
		Kind:       "journey",
		ID:         "journey-1",
		Title:      "Journey",
		Status:     "active",
		Severity:   "warn",
		Invariants: []string{"inv-1"},
		Checks: []CheckSpec{
			{ID: "c1", Engine: "cel", Policy: "policies/rule.cel"},
		},
	}
	if err := ValidateAll(repoRoot, []*IntentDoc{inv, journey}); err != nil {
		t.Fatalf("ValidateAll returned unexpected error: %v", err)
	}
}

func TestJourneyStep_JSONMarshaling(t *testing.T) {
	step := JourneyStep{ID: "step-1", Actor: "user", Action: "click", Expects: "ok"}
	data, err := json.Marshal(step)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var m map[string]string
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	want := map[string]string{"id": "step-1", "actor": "user", "action": "click", "expects": "ok"}
	if !reflect.DeepEqual(m, want) {
		t.Errorf("JSON keys/values = %v, want %v (raw: %s)", m, want, string(data))
	}
}