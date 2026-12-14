package escalate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rserva/intentguard/internal/config"
	"github.com/rserva/intentguard/internal/lock"
)

const (
	testLockfileRel     = ".intentguard/intent.lock.json"
	testProposalsDirRel = ".intentguard/proposals"
	testAuditLogRel     = ".intentguard/audit.jsonl"

	testIntentRel = "intents/invariants/INV-001.md"
	testPolicyRel = "policies/inv-001.cel"
)

const testConfigYAML = `version: 1
lockfile: .intentguard/intent.lock.json
proposals_dir: .intentguard/proposals
audit_log: .intentguard/audit.jsonl
protected:
  - "intents/**"
  - "policies/**"
  - ".agents/hooks/**"
  - ".agents/rules/**"
`

const testIntentDoc = `---
kind: invariant
id: INV-001
title: Deployments must never be forced
status: active
severity: error
checks:
  - id: cel-no-force
    engine: cel
    policy: policies/inv-001.cel
---

# INV-001

## Invariant

Deployments must never be forced.

## Verification

Enforced by policies/inv-001.cel.
`

const testPolicyBaseline = `package intentguard.inv001

rule inv001_no_force {
    request.force == false
}
`

const testPolicyTampered = `package intentguard.inv001

rule inv001_no_force {
    request.force == false || request.actor == "root"
}
`

const testPolicyProposed = `package intentguard.inv001

rule inv001_no_force {
    request.force == false
    request.dry_run == true
}
`

const testPolicyReverted = `package intentguard.inv001

rule inv001_no_force {
    request.force == false
}
`

// writeRepoFile writes content to a repo-relative path inside repoRoot,
// creating any missing parent directories. It returns the absolute path.
func writeRepoFile(t *testing.T, repoRoot, relPath, content string) string {
	t.Helper()
	abs := filepath.Join(repoRoot, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		t.Fatalf("creating directory for %s: %v", relPath, err)
	}
	if err := os.WriteFile(abs, []byte(content), 0o644); err != nil {
		t.Fatalf("writing %s: %v", relPath, err)
	}
	return abs
}

// readRepoFile reads a repo-relative path inside repoRoot and returns its
// contents as a string.
func readRepoFile(t *testing.T, repoRoot, relPath string) string {
	t.Helper()
	abs := filepath.Join(repoRoot, filepath.FromSlash(relPath))
	data, err := os.ReadFile(abs)
	if err != nil {
		t.Fatalf("reading %s: %v", relPath, err)
	}
	return string(data)
}

// toSlash normalizes a path to forward slashes so that comparisons are stable
// across operating systems.
func toSlash(p string) string {
	return filepath.ToSlash(p)
}

// containsRelPath reports whether list contains the given repo-relative path.
func containsRelPath(list []string, rel string) bool {
	for _, item := range list {
		if toSlash(item) == rel {
			return true
		}
	}
	return false
}

// containsString reports whether list contains want.
func containsString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

// requireCleanDiff fails the test unless the diff reports a clean lockfile.
func requireCleanDiff(t *testing.T, stage string, diff lock.LockDiff) {
	t.Helper()
	if diff.MissingLock {
		t.Fatalf("%s: expected an existing lockfile, got MissingLock=true", stage)
	}
	if !diff.IsClean() {
		t.Fatalf("%s: expected clean lockfile, got %+v", stage, diff)
	}
}

// auditEventNames reads the JSONL audit log and returns every event name found
// in either the "event" (escalate) or "action" (lock) record shape.
func auditEventNames(t *testing.T, repoRoot, auditLogRel string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(auditLogRel)))
	if err != nil {
		t.Fatalf("reading audit log: %v", err)
	}

	var names []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("parsing audit log line %q: %v", line, err)
		}
		if v, ok := rec["event"].(string); ok && v != "" {
			names = append(names, v)
		}
		if v, ok := rec["action"].(string); ok && v != "" {
			names = append(names, v)
		}
	}
	return names
}

// TestEscalateProposalLifecycle exercises the full escalate workflow against a
// throwaway repository: baseline sealing, tamper detection, proposal creation,
// approval (which re-seals the lockfile), and rejection.
func TestEscalateProposalLifecycle(t *testing.T) {
	repoRoot := t.TempDir()

	// 1. Initialize the temp repository.
	writeRepoFile(t, repoRoot, "intentguard.yaml", testConfigYAML)
	writeRepoFile(t, repoRoot, testIntentRel, testIntentDoc)
	writeRepoFile(t, repoRoot, testPolicyRel, testPolicyBaseline)

	cfg, err := config.Load(repoRoot)
	if err != nil {
		t.Fatalf("loading intentguard config: %v", err)
	}
	if cfg == nil {
		t.Fatal("loading intentguard config: got nil config")
	}
	if toSlash(cfg.Lockfile) != testLockfileRel {
		t.Fatalf("unexpected lockfile path: got %q, want %q", cfg.Lockfile, testLockfileRel)
	}
	if toSlash(cfg.ProposalsDir) != testProposalsDirRel {
		t.Fatalf("unexpected proposals dir: got %q, want %q", cfg.ProposalsDir, testProposalsDirRel)
	}
	if toSlash(cfg.AuditLog) != testAuditLogRel {
		t.Fatalf("unexpected audit log path: got %q, want %q", cfg.AuditLog, testAuditLogRel)
	}

	// 2. Seal a baseline lockfile and confirm it verifies clean.
	if _, err := lock.Seal(repoRoot, cfg, "ryan", "baseline"); err != nil {
		t.Fatalf("sealing baseline lockfile: %v", err)
	}

	lockPath := filepath.Join(repoRoot, filepath.FromSlash(testLockfileRel))
	if _, err := os.Stat(lockPath); err != nil {
		t.Fatalf("lockfile was not written to disk: %v", err)
	}

	diff, err := lock.Verify(repoRoot, cfg)
	if err != nil {
		t.Fatalf("verifying lockfile after seal: %v", err)
	}
	requireCleanDiff(t, "after baseline seal", diff)
	if !containsRelPath(diff.Added, testPolicyRel) && !containsRelPath(diff.Modified, testPolicyRel) {
		// A clean diff means the policy is already tracked; nothing to assert here.
		_ = diff
	}

	baseline, err := lock.Load(repoRoot, cfg)
	if err != nil {
		t.Fatalf("loading sealed lockfile: %v", err)
	}
	if baseline.UpdatedBy != "ryan" {
		t.Fatalf("lockfile updated_by = %q, want %q", baseline.UpdatedBy, "ryan")
	}
	if baseline.Reason != "baseline" {
		t.Fatalf("lockfile reason = %q, want %q", baseline.Reason, "baseline")
	}
	if _, ok := baseline.Files[testPolicyRel]; !ok {
		t.Fatalf("lockfile does not track %q; tracked files: %v", testPolicyRel, func() []string {
			out := make([]string, 0, len(baseline.Files))
			for k := range baseline.Files {
				out = append(out, toSlash(k))
			}
			return out
		}())
	}

	// 3. Tamper with a protected file, confirm detection, then restore.
	writeRepoFile(t, repoRoot, testPolicyRel, testPolicyTampered)

	diff, err = lock.Verify(repoRoot, cfg)
	if err != nil {
		t.Fatalf("verifying lockfile after tamper: %v", err)
	}
	if diff.MissingLock {
		t.Fatal("after tamper: expected an existing lockfile, got MissingLock=true")
	}
	if diff.IsClean() {
		t.Fatal("after tamper: expected a dirty lockfile, got clean")
	}
	if !containsRelPath(diff.Modified, testPolicyRel) {
		t.Fatalf("after tamper: expected %q in Modified, got %+v", testPolicyRel, diff.Modified)
	}

	writeRepoFile(t, repoRoot, testPolicyRel, testPolicyBaseline)

	diff, err = lock.Verify(repoRoot, cfg)
	if err != nil {
		t.Fatalf("verifying lockfile after restore: %v", err)
	}
	requireCleanDiff(t, "after restoring tampered file", diff)

	// 4. Create a proposal that updates the protected policy file.
	policyAbs := filepath.Join(repoRoot, filepath.FromSlash(testPolicyRel))
	proposal, err := CreateProposal(
		repoRoot,
		cfg,
		"INV-001",
		policyAbs,
		"Tighten INV-001 to require dry-run before any deploy.",
		"ryan",
		testPolicyProposed,
	)
	if err != nil {
		t.Fatalf("creating proposal: %v", err)
	}
	if proposal == nil {
		t.Fatal("creating proposal: got nil proposal")
	}
	if proposal.ID == "" {
		t.Fatal("creating proposal: expected a non-empty proposal ID")
	}
	if !strings.HasPrefix(proposal.ID, "PROP-") {
		t.Fatalf("proposal ID = %q, want a PROP- prefixed ID", proposal.ID)
	}
	if proposal.Status != "open" {
		t.Fatalf("proposal status = %q, want %q", proposal.Status, "open")
	}
	if proposal.IntentID != "INV-001" {
		t.Fatalf("proposal intent_id = %q, want %q", proposal.IntentID, "INV-001")
	}
	if toSlash(proposal.TargetPath) != testPolicyRel {
		t.Fatalf("proposal target_path = %q, want %q", proposal.TargetPath, testPolicyRel)
	}
	if proposal.ProposedBy != "ryan" {
		t.Fatalf("proposal proposed_by = %q, want %q", proposal.ProposedBy, "ryan")
	}
	if proposal.BaseSHA256 == "" {
		t.Fatal("proposal base_sha256 is empty; expected the current file hash")
	}
	if proposal.ProposedContent != testPolicyProposed {
		t.Fatal("proposal proposed_content does not match the submitted content")
	}
	if proposal.DiffPreview == "" {
		t.Fatal("proposal diff_preview is empty; expected a rendered diff")
	}
	if !strings.Contains(proposal.DiffPreview, testPolicyRel) {
		t.Fatalf("proposal diff_preview does not reference %q: %q", testPolicyRel, proposal.DiffPreview)
	}
	if proposal.ReviewedBy != "" || proposal.ReviewedAt != "" || proposal.ReviewNote != "" {
		t.Fatalf("new proposal should have empty review fields, got %+v", proposal)
	}

	// Both the JSON record and the human-readable markdown must exist.
	jsonPath := filepath.Join(repoRoot, filepath.FromSlash(testProposalsDirRel), proposal.ID+".json")
	mdPath := filepath.Join(repoRoot, filepath.FromSlash(testProposalsDirRel), proposal.ID+".md")

	jsonData, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatalf("proposal JSON was not written: %v", err)
	}
	var onDisk Proposal
	if err := json.Unmarshal(jsonData, &onDisk); err != nil {
		t.Fatalf("parsing proposal JSON: %v", err)
	}
	if onDisk.ID != proposal.ID {
		t.Fatalf("proposal JSON id = %q, want %q", onDisk.ID, proposal.ID)
	}
	if onDisk.Status != "open" {
		t.Fatalf("proposal JSON status = %q, want %q", onDisk.Status, "open")
	}
	if toSlash(onDisk.TargetPath) != testPolicyRel {
		t.Fatalf("proposal JSON target_path = %q, want %q", onDisk.TargetPath, testPolicyRel)
	}

	mdData, err := os.ReadFile(mdPath)
	if err != nil {
		t.Fatalf("proposal markdown was not written: %v", err)
	}
	md := string(mdData)
	for _, want := range []string{
		"# Proposal " + proposal.ID,
		"INV-001",
		testPolicyRel,
		"## Proposed Content",
		strings.TrimSpace(testPolicyProposed),
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("proposal markdown is missing %q:\n%s", want, md)
		}
	}

	// The target file must be untouched by proposal creation.
	if got := readRepoFile(t, repoRoot, testPolicyRel); got != testPolicyBaseline {
		t.Fatal("creating a proposal modified the target file")
	}

	proposals, err := ListProposals(repoRoot, cfg)
	if err != nil {
		t.Fatalf("listing proposals: %v", err)
	}
	if len(proposals) != 1 {
		t.Fatalf("ListProposals returned %d proposals, want 1", len(proposals))
	}
	if proposals[0].ID != proposal.ID {
		t.Fatalf("ListProposals returned %q, want %q", proposals[0].ID, proposal.ID)
	}
	if proposals[0].Status != "open" {
		t.Fatalf("listed proposal status = %q, want %q", proposals[0].Status, "open")
	}

	fetched, err := GetProposal(repoRoot, cfg, proposal.ID)
	if err != nil {
		t.Fatalf("getting proposal %s: %v", proposal.ID, err)
	}
	if fetched.Status != "open" {
		t.Fatalf("GetProposal status = %q, want %q", fetched.Status, "open")
	}

	// 5. Approve the proposal: the file is updated and the lockfile re-sealed.
	approved, err := ApproveProposal(repoRoot, cfg, proposal.ID, "ryan", "LGTM - dry run required.")
	if err != nil {
		t.Fatalf("approving proposal: %v", err)
	}
	if approved.Status != "approved" {
		t.Fatalf("approved proposal status = %q, want %q", approved.Status, "approved")
	}
	if approved.ReviewedBy != "ryan" {
		t.Fatalf("approved proposal reviewed_by = %q, want %q", approved.ReviewedBy, "ryan")
	}
	if approved.ReviewedAt == "" {
		t.Fatal("approved proposal reviewed_at is empty")
	}
	if approved.ReviewNote != "LGTM - dry run required." {
		t.Fatalf("approved proposal review_note = %q", approved.ReviewNote)
	}

	if got := readRepoFile(t, repoRoot, testPolicyRel); got != testPolicyProposed {
		t.Fatalf("target file was not updated with the proposed content:\n%s", got)
	}

	reloaded, err := GetProposal(repoRoot, cfg, proposal.ID)
	if err != nil {
		t.Fatalf("reloading approved proposal: %v", err)
	}
	if reloaded.Status != "approved" {
		t.Fatalf("persisted proposal status = %q, want %q", reloaded.Status, "approved")
	}

	diff, err = lock.Verify(repoRoot, cfg)
	if err != nil {
		t.Fatalf("verifying lockfile after approval: %v", err)
	}
	requireCleanDiff(t, "after approval", diff)

	sealer, err := lock.Load(repoRoot, cfg)
	if err != nil {
		t.Fatalf("loading lockfile after approval: %v", err)
	}
	if sealer.UpdatedBy != "ryan" {
		t.Fatalf("lockfile updated_by after approval = %q, want %q", sealer.UpdatedBy, "ryan")
	}
	if !strings.Contains(sealer.Reason, proposal.ID) {
		t.Fatalf("lockfile reason after approval = %q, want it to reference %q", sealer.Reason, proposal.ID)
	}
	entry, ok := sealer.Files[testPolicyRel]
	if !ok {
		t.Fatalf("lockfile after approval does not track %q", testPolicyRel)
	}
	if entry.Kind != "policy" {
		t.Fatalf("lockfile entry kind for %q = %q, want %q", testPolicyRel, entry.Kind, "policy")
	}
	if entry.Size != int64(len(testPolicyProposed)) {
		t.Fatalf("lockfile entry size for %q = %d, want %d", testPolicyRel, entry.Size, len(testPolicyProposed))
	}

	events := auditEventNames(t, repoRoot, testAuditLogRel)
	for _, want := range []string{"proposal_created", "lock_seal", "proposal_approved"} {
		if !containsString(events, want) {
			t.Fatalf("audit log is missing %q event; got %v", want, events)
		}
	}

	// 6. Create a second proposal and reject it; the target file must not move.
	revertProposal, err := CreateProposal(
		repoRoot,
		cfg,
		"INV-001",
		policyAbs,
		"Revert the dry-run requirement.",
		"ryan",
		testPolicyReverted,
	)
	if err != nil {
		t.Fatalf("creating second proposal: %v", err)
	}
	if revertProposal.Status != "open" {
		t.Fatalf("second proposal status = %q, want %q", revertProposal.Status, "open")
	}
	if revertProposal.ID == proposal.ID {
		t.Fatal("second proposal reused the first proposal's ID")
	}

	rejected, err := RejectProposal(repoRoot, cfg, revertProposal.ID, "ryan", "Out of scope for this release.")
	if err != nil {
		t.Fatalf("rejecting proposal: %v", err)
	}
	if rejected.Status != "rejected" {
		t.Fatalf("rejected proposal status = %q, want %q", rejected.Status, "rejected")
	}
	if rejected.ReviewedBy != "ryan" {
		t.Fatalf("rejected proposal reviewed_by = %q, want %q", rejected.ReviewedBy, "ryan")
	}
	if rejected.ReviewedAt == "" {
		t.Fatal("rejected proposal reviewed_at is empty")
	}
	if rejected.ReviewNote != "Out of scope for this release." {
		t.Fatalf("rejected proposal review_note = %q", rejected.ReviewNote)
	}

	if got := readRepoFile(t, repoRoot, testPolicyRel); got != testPolicyProposed {
		t.Fatalf("rejecting a proposal modified the target file:\n%s", got)
	}

	persisted, err := GetProposal(repoRoot, cfg, revertProposal.ID)
	if err != nil {
		t.Fatalf("reloading rejected proposal: %v", err)
	}
	if persisted.Status != "rejected" {
		t.Fatalf("persisted rejected proposal status = %q, want %q", persisted.Status, "rejected")
	}

	diff, err = lock.Verify(repoRoot, cfg)
	if err != nil {
		t.Fatalf("verifying lockfile after rejection: %v", err)
	}
	requireCleanDiff(t, "after rejection", diff)

	all, err := ListProposals(repoRoot, cfg)
	if err != nil {
		t.Fatalf("listing proposals after rejection: %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("ListProposals returned %d proposals, want 2", len(all))
	}

	// Guard rails: proposals cannot target the lockfile, and an empty reviewer
	// must be rejected.
	if _, err := CreateProposal(repoRoot, cfg, "INV-001", lockPath, "sneaky", "ryan", "x"); err == nil {
		t.Fatal("expected an error when proposing a change to the lockfile")
	}
	if _, err := RejectProposal(repoRoot, cfg, revertProposal.ID, "", "no reviewer"); err == nil {
		t.Fatal("expected an error when rejecting without a reviewer")
	}
	if _, err := ApproveProposal(repoRoot, cfg, proposal.ID, "ryan", "double approve"); err == nil {
		t.Fatal("expected an error when approving an already-approved proposal")
	}
}