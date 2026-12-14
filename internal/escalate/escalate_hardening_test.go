package escalate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rserva/intentguard/internal/config"
)

func hardeningConfig() *config.Config {
	return &config.Config{
		IntentsDir:   "intents",
		ProposalsDir: "proposals",
		Lockfile:     "intent.lock.json",
		AuditLog:     "audit/events.jsonl",
		ProtectedPaths: []string{
			"protected.txt",
			"intents/**",
		},
	}
}

func mustWriteFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestGetProposalRejectsTraversalIDs(t *testing.T) {
	cfg := hardeningConfig()
	repo := t.TempDir()

	for _, id := range []string{"../../secret", "bad/id", "PROP-../../secret", "PROP-good/../../secret"} {
		t.Run(id, func(t *testing.T) {
			_, err := GetProposal(repo, cfg, id)
			if err == nil {
				t.Fatalf("GetProposal(%q) expected error", id)
			}
		})
	}
}

func TestApproveProposalRejectsTraversalIDs(t *testing.T) {
	cfg := hardeningConfig()
	repo := t.TempDir()

	for _, id := range []string{"../../secret", "bad/id", "PROP-../../secret", "PROP-good/../../secret"} {
		t.Run(id, func(t *testing.T) {
			_, err := ApproveProposal(repo, cfg, id, "alice", "approve")
			if err == nil {
				t.Fatalf("ApproveProposal(%q) expected error", id)
			}
		})
	}
}

func TestRejectProposalRejectsTraversalIDs(t *testing.T) {
	cfg := hardeningConfig()
	repo := t.TempDir()

	for _, id := range []string{"../../secret", "bad/id", "PROP-../../secret", "PROP-good/../../secret"} {
		t.Run(id, func(t *testing.T) {
			_, err := RejectProposal(repo, cfg, id, "alice", "reject")
			if err == nil {
				t.Fatalf("RejectProposal(%q) expected error", id)
			}
		})
	}
}

func TestApproveProposalRejectsTamperedTargetPath(t *testing.T) {
	tests := []struct {
		name       string
		targetPath string
	}{
		{name: "traversal", targetPath: "../../outside.txt"},
		{name: "lockfile", targetPath: "intent.lock.json"},
		{name: "unprotected", targetPath: "readme.txt"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := hardeningConfig()
			repo := t.TempDir()

			proposalDir := filepath.Join(repo, cfg.ProposalsDir)
			if err := os.MkdirAll(proposalDir, 0o755); err != nil {
				t.Fatalf("mkdir proposals: %v", err)
			}

			p := &Proposal{
				ID:              "PROP-20260101-000000-aaaa",
				IntentID:        "INT-001",
				TargetPath:      tc.targetPath,
				Rationale:       "tampered",
				ProposedBy:      "tester",
				CreatedAt:       "2026-01-01T00:00:00Z",
				Status:          "open",
				BaseSHA256:      "",
				ProposedContent: "malicious",
			}

			data, err := json.MarshalIndent(p, "", "  ")
			if err != nil {
				t.Fatalf("marshal proposal: %v", err)
			}
			if err := os.WriteFile(filepath.Join(proposalDir, p.ID+".json"), data, 0o644); err != nil {
				t.Fatalf("write proposal: %v", err)
			}

			_, err = ApproveProposal(repo, cfg, p.ID, "alice", "approve")
			if err == nil {
				t.Fatalf("ApproveProposal expected error for target_path %q", tc.targetPath)
			}
		})
	}
}

func TestCreateProposalRejectsUnknownIntentForExistingFile(t *testing.T) {
	cfg := hardeningConfig()
	repo := t.TempDir()

	mustWriteFile(t, filepath.Join(repo, "intents", "invariants", "INV-001.md"), []byte("---\nkind: invariant\nid: INV-001\ntitle: Existing\n---\nBody\n"))
	original := []byte("original protected content\n")
	mustWriteFile(t, filepath.Join(repo, "protected.txt"), original)

	_, err := CreateProposal(repo, cfg, "INT-UNKNOWN", "protected.txt", "change", "tester", "new content\n")
	if err == nil {
		t.Fatal("CreateProposal expected error for unknown intent")
	}
	if !strings.Contains(err.Error(), "does not match any known intent") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestCreateProposalAllowsNewIntentForNewIntentFile(t *testing.T) {
	cfg := hardeningConfig()
	repo := t.TempDir()

	if err := os.MkdirAll(filepath.Join(repo, "intents"), 0o755); err != nil {
		t.Fatalf("mkdir intents: %v", err)
	}

	p, err := CreateProposal(repo, cfg, "INT-NEW", "intents/INT-NEW.md", "new intent", "tester", "---\nkind: invariant\nid: INT-NEW\ntitle: New\n---\nBody\n")
	if err != nil {
		t.Fatalf("CreateProposal returned error: %v", err)
	}
	if p == nil {
		t.Fatal("expected proposal")
	}
	if p.IntentID != "INT-NEW" {
		t.Fatalf("expected intent INT-NEW, got %q", p.IntentID)
	}
}

func TestApproveProposalRollsBackWhenSealFails(t *testing.T) {
	cfg := hardeningConfig()
	repo := t.TempDir()

	original := []byte("original protected content\n")
	target := filepath.Join(repo, "protected.txt")
	mustWriteFile(t, target, original)

	p, err := CreateProposal(repo, cfg, "INT-001", "protected.txt", "change", "tester", "modified content\n")
	if err != nil {
		t.Fatalf("CreateProposal returned error: %v", err)
	}

	lockPath := filepath.Join(repo, cfg.Lockfile)
	if err := os.MkdirAll(lockPath, 0o755); err != nil {
		t.Fatalf("mkdir lockfile directory: %v", err)
	}

	_, err = ApproveProposal(repo, cfg, p.ID, "alice", "approve")
	if err == nil {
		t.Fatal("ApproveProposal expected error when lock.Seal fails")
	}
	if !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("expected rollback error, got: %v", err)
	}

	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read target after rollback: %v", err)
	}
	if string(got) != string(original) {
		t.Fatalf("target not rolled back: got %q, want %q", string(got), string(original))
	}
}

func TestApproveProposalRollsBackNewFileWhenSealFails(t *testing.T) {
	cfg := hardeningConfig()
	repo := t.TempDir()

	p, err := CreateProposal(repo, cfg, "INT-001", "intents/INT-NEW.yaml", "new intent", "tester", "id: INT-NEW\n")
	if err != nil {
		t.Fatalf("CreateProposal returned error: %v", err)
	}

	lockPath := filepath.Join(repo, cfg.Lockfile)
	if err := os.MkdirAll(lockPath, 0o755); err != nil {
		t.Fatalf("mkdir lockfile directory: %v", err)
	}

	_, err = ApproveProposal(repo, cfg, p.ID, "alice", "approve")
	if err == nil {
		t.Fatal("ApproveProposal expected error when lock.Seal fails")
	}

	target := filepath.Join(repo, "intents", "INT-NEW.yaml")
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("expected newly created target to be removed after rollback, stat err=%v", err)
	}
}

func TestValidateProposalIDRejectsTraversal(t *testing.T) {
	for _, id := range []string{"", "   ", "../../secret", "bad/id", "PROP-../../secret", "PROP-good/../../secret"} {
		if err := validateProposalID(id); err == nil {
			t.Fatalf("validateProposalID(%q) expected error", id)
		}
	}
}

func TestValidateProposalIDAcceptsValidIDs(t *testing.T) {
	for _, id := range []string{"PROP-20260101-000000-aaaa", "PROP-abc-123"} {
		if err := validateProposalID(id); err != nil {
			t.Fatalf("validateProposalID(%q) unexpected error: %v", id, err)
		}
	}
}

func TestCreateProposalRejectsSymlinkTarget(t *testing.T) {
	cfg := hardeningConfig()
	repo := t.TempDir()

	outside := filepath.Join(t.TempDir(), "outside.txt")
	mustWriteFile(t, outside, []byte("outside\n"))

	target := filepath.Join(repo, "protected.txt")
	if err := os.Symlink(outside, target); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}

	_, err := CreateProposal(repo, cfg, "INT-001", "protected.txt", "change", "tester", "new\n")
	if err == nil {
		t.Fatal("CreateProposal expected error for symlink target")
	}
	if !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink error, got: %v", err)
	}
}

func TestApproveProposalRejectsSymlinkTarget(t *testing.T) {
	cfg := hardeningConfig()
	repo := t.TempDir()

	outside := filepath.Join(t.TempDir(), "outside.txt")
	mustWriteFile(t, outside, []byte("outside\n"))

	target := filepath.Join(repo, "protected.txt")
	if err := os.Symlink(outside, target); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}

	proposalDir := filepath.Join(repo, cfg.ProposalsDir)
	if err := os.MkdirAll(proposalDir, 0o755); err != nil {
		t.Fatalf("mkdir proposals: %v", err)
	}

	p := &Proposal{
		ID:              "PROP-20260101-000000-bbbb",
		IntentID:        "INT-001",
		TargetPath:      "protected.txt",
		Rationale:       "change",
		ProposedBy:      "tester",
		CreatedAt:       "2026-01-01T00:00:00Z",
		Status:          "open",
		BaseSHA256:      sha256Hex([]byte("outside\n")),
		ProposedContent: "modified\n",
	}

	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		t.Fatalf("marshal proposal: %v", err)
	}
	if err := os.WriteFile(filepath.Join(proposalDir, p.ID+".json"), data, 0o644); err != nil {
		t.Fatalf("write proposal: %v", err)
	}

	_, err = ApproveProposal(repo, cfg, p.ID, "alice", "approve")
	if err == nil {
		t.Fatal("ApproveProposal expected error for symlink target")
	}
	if !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink error, got: %v", err)
	}
}