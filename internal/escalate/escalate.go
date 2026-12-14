package escalate

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rserva/intentguard/internal/config"
	"github.com/rserva/intentguard/internal/lock"
)

// Proposal represents a proposed change to a protected file.
type Proposal struct {
	ID              string `json:"id"`
	IntentID        string `json:"intent_id"`
	TargetPath      string `json:"target_path"`
	Rationale       string `json:"rationale"`
	ProposedBy      string `json:"proposed_by"`
	CreatedAt       string `json:"created_at"`
	Status          string `json:"status"`
	BaseSHA256      string `json:"base_sha256"`
	ProposedContent string `json:"proposed_content"`
	DiffPreview     string `json:"diff_preview"`
	ReviewedBy      string `json:"reviewed_by"`
	ReviewedAt      string `json:"reviewed_at"`
	ReviewNote      string `json:"review_note"`
}

// CreateProposal creates a new proposal for changing a protected file.
func CreateProposal(repoRoot string, cfg *config.Config, intentID, targetPath, rationale, proposedBy, proposedContent string) (*Proposal, error) {
	relPath, ok := config.NormalizeRelPath(repoRoot, targetPath)
	if !ok {
		return nil, fmt.Errorf("target path %q is outside the repository", targetPath)
	}

	protected, _ := cfg.IsProtectedPath(repoRoot, relPath)
	if !protected {
		return nil, fmt.Errorf("target path %q is not a protected path", relPath)
	}

	if relPath == cfg.Lockfile {
		return nil, fmt.Errorf("cannot create proposal for lockfile %q; use 'lock' or 'approve' instead", cfg.Lockfile)
	}

	absPath := filepath.Join(repoRoot, relPath)
	var oldContent string
	var baseSHA256 string

	data, err := os.ReadFile(absPath)
	if err == nil {
		oldContent = string(data)
		hash := sha256.Sum256(data)
		baseSHA256 = hex.EncodeToString(hash[:])
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("reading target file %s: %w", absPath, err)
	}

	diffPreview := buildDiffPreview(oldContent, proposedContent, relPath)

	id, err := generateID()
	if err != nil {
		return nil, fmt.Errorf("generating proposal ID: %w", err)
	}

	now := time.Now().UTC().Format(time.RFC3339)

	p := &Proposal{
		ID:              id,
		IntentID:        intentID,
		TargetPath:      relPath,
		Rationale:       rationale,
		ProposedBy:      proposedBy,
		CreatedAt:       now,
		Status:          "open",
		BaseSHA256:      baseSHA256,
		ProposedContent: proposedContent,
		DiffPreview:     diffPreview,
	}

	if err := saveProposal(repoRoot, cfg, p); err != nil {
		return nil, fmt.Errorf("saving proposal: %w", err)
	}

	if err := appendAuditEvent(repoRoot, cfg, "proposal_created", map[string]any{
		"id":          p.ID,
		"intent_id":   p.IntentID,
		"target_path": p.TargetPath,
		"rationale":   p.Rationale,
		"proposed_by": p.ProposedBy,
	}); err != nil {
		return nil, fmt.Errorf("appending audit event: %w", err)
	}

	return p, nil
}

// ListProposals returns all proposals in the proposals directory.
func ListProposals(repoRoot string, cfg *config.Config) ([]*Proposal, error) {
	dir := filepath.Join(repoRoot, cfg.ProposalsDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading proposals directory: %w", err)
	}

	var proposals []*Proposal
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		p, err := GetProposal(repoRoot, cfg, id)
		if err != nil {
			return nil, fmt.Errorf("loading proposal %s: %w", id, err)
		}
		proposals = append(proposals, p)
	}

	return proposals, nil
}

// GetProposal loads a proposal by ID.
func GetProposal(repoRoot string, cfg *config.Config, id string) (*Proposal, error) {
	path := filepath.Join(repoRoot, cfg.ProposalsDir, id+".json")
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading proposal %s: %w", id, err)
	}

	var p Proposal
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("parsing proposal %s: %w", id, err)
	}

	return &p, nil
}

// ApproveProposal approves a proposal and applies the proposed changes.
func ApproveProposal(repoRoot string, cfg *config.Config, id, approver, note string) (*Proposal, error) {
	if approver == "" {
		return nil, fmt.Errorf("approver must not be empty")
	}

	p, err := GetProposal(repoRoot, cfg, id)
	if err != nil {
		return nil, err
	}

	if p.Status != "open" {
		return nil, fmt.Errorf("proposal %s is not open (status: %s)", id, p.Status)
	}

	absPath := filepath.Join(repoRoot, p.TargetPath)
	if p.BaseSHA256 == "" {
		if _, err := os.Stat(absPath); err == nil {
			return nil, fmt.Errorf("target file %s now exists but did not when proposal was created", p.TargetPath)
		}
	} else {
		data, err := os.ReadFile(absPath)
		if err != nil {
			return nil, fmt.Errorf("reading target file %s: %w", absPath, err)
		}
		hash := sha256.Sum256(data)
		currentSHA := hex.EncodeToString(hash[:])
		if currentSHA != p.BaseSHA256 {
			return nil, fmt.Errorf("target file %s has been modified since proposal was created (expected SHA256 %s, got %s)", p.TargetPath, p.BaseSHA256, currentSHA)
		}
	}

	if err := os.MkdirAll(filepath.Dir(absPath), 0o755); err != nil {
		return nil, fmt.Errorf("creating parent directories for %s: %w", absPath, err)
	}
	if err := os.WriteFile(absPath, []byte(p.ProposedContent), 0o644); err != nil {
		return nil, fmt.Errorf("writing proposed content to %s: %w", absPath, err)
	}

	now := time.Now().UTC().Format(time.RFC3339)
	p.Status = "approved"
	p.ReviewedBy = approver
	p.ReviewedAt = now
	p.ReviewNote = note

	if err := saveProposal(repoRoot, cfg, p); err != nil {
		return nil, fmt.Errorf("saving updated proposal: %w", err)
	}

	reason := fmt.Sprintf("Approved %s (%s): %s", p.ID, p.TargetPath, note)
	if _, err := lock.Seal(repoRoot, cfg, approver, reason); err != nil {
		return nil, fmt.Errorf("sealing lockfile: %w", err)
	}

	if err := appendAuditEvent(repoRoot, cfg, "proposal_approved", map[string]any{
		"id":          p.ID,
		"intent_id":   p.IntentID,
		"target_path": p.TargetPath,
		"approver":    approver,
		"note":        note,
	}); err != nil {
		return nil, fmt.Errorf("appending audit event: %w", err)
	}

	return p, nil
}

// RejectProposal rejects a proposal.
func RejectProposal(repoRoot string, cfg *config.Config, id, reviewer, reason string) (*Proposal, error) {
	if reviewer == "" {
		return nil, fmt.Errorf("reviewer must not be empty")
	}

	p, err := GetProposal(repoRoot, cfg, id)
	if err != nil {
		return nil, err
	}

	if p.Status != "open" {
		return nil, fmt.Errorf("proposal %s is not open (status: %s)", id, p.Status)
	}

	now := time.Now().UTC().Format(time.RFC3339)
	p.Status = "rejected"
	p.ReviewedBy = reviewer
	p.ReviewedAt = now
	p.ReviewNote = reason

	if err := saveProposal(repoRoot, cfg, p); err != nil {
		return nil, fmt.Errorf("saving updated proposal: %w", err)
	}

	if err := appendAuditEvent(repoRoot, cfg, "proposal_rejected", map[string]any{
		"id":          p.ID,
		"intent_id":   p.IntentID,
		"target_path": p.TargetPath,
		"reviewer":    reviewer,
		"reason":      reason,
	}); err != nil {
		return nil, fmt.Errorf("appending audit event: %w", err)
	}

	return p, nil
}

func generateID() (string, error) {
	now := time.Now().UTC()
	timestamp := now.Format("20060102-150405")

	b := make([]byte, 2)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("reading random bytes: %w", err)
	}
	hexStr := hex.EncodeToString(b)

	return fmt.Sprintf("PROP-%s-%s", timestamp, hexStr), nil
}

func saveProposal(repoRoot string, cfg *config.Config, p *Proposal) error {
	dir := filepath.Join(repoRoot, cfg.ProposalsDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("creating proposals directory: %w", err)
	}

	jsonData, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling proposal to JSON: %w", err)
	}
	jsonPath := filepath.Join(dir, p.ID+".json")
	if err := os.WriteFile(jsonPath, jsonData, 0o644); err != nil {
		return fmt.Errorf("writing proposal JSON: %w", err)
	}

	mdContent := renderProposalMarkdown(p)
	mdPath := filepath.Join(dir, p.ID+".md")
	if err := os.WriteFile(mdPath, []byte(mdContent), 0o644); err != nil {
		return fmt.Errorf("writing proposal markdown: %w", err)
	}

	return nil
}

func renderProposalMarkdown(p *Proposal) string {
	var buf strings.Builder

	buf.WriteString(fmt.Sprintf("# Proposal %s\n\n", p.ID))

	buf.WriteString("## Intent\n\n")
	buf.WriteString(fmt.Sprintf("- **Intent ID**: %s\n", p.IntentID))
	buf.WriteString(fmt.Sprintf("- **Target Path**: %s\n\n", p.TargetPath))

	buf.WriteString("## Details\n\n")
	buf.WriteString(fmt.Sprintf("- **Rationale**: %s\n", p.Rationale))
	buf.WriteString(fmt.Sprintf("- **Proposed By**: %s\n", p.ProposedBy))
	buf.WriteString(fmt.Sprintf("- **Created At**: %s\n", p.CreatedAt))
	buf.WriteString(fmt.Sprintf("- **Status**: %s\n", p.Status))
	if p.ReviewedBy != "" {
		buf.WriteString(fmt.Sprintf("- **Reviewed By**: %s\n", p.ReviewedBy))
	}
	if p.ReviewedAt != "" {
		buf.WriteString(fmt.Sprintf("- **Reviewed At**: %s\n", p.ReviewedAt))
	}
	if p.ReviewNote != "" {
		buf.WriteString(fmt.Sprintf("- **Review Note**: %s\n", p.ReviewNote))
	}
	buf.WriteString("\n")

	if p.DiffPreview != "" {
		buf.WriteString("## Diff Preview\n\n")
		buf.WriteString("```diff\n")
		buf.WriteString(p.DiffPreview)
		buf.WriteString("\n```\n\n")
	}

	buf.WriteString("## Proposed Content\n\n")
	buf.WriteString("```\n")
	buf.WriteString(p.ProposedContent)
	buf.WriteString("\n```\n")

	return buf.String()
}

func appendAuditEvent(repoRoot string, cfg *config.Config, event string, data map[string]any) error {
	logPath := filepath.Join(repoRoot, cfg.AuditLog)
	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		return fmt.Errorf("creating audit log directory: %w", err)
	}

	entry := map[string]any{
		"event":     event,
		"timestamp": time.Now().UTC().Format(time.RFC3339),
		"data":      data,
	}

	jsonData, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshaling audit event: %w", err)
	}

	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("opening audit log: %w", err)
	}
	defer f.Close()

	if _, err := f.Write(append(jsonData, '\n')); err != nil {
		return fmt.Errorf("writing audit event: %w", err)
	}

	return nil
}

func buildDiffPreview(oldContent, newContent, targetPath string) string {
	if oldContent == newContent {
		return ""
	}

	oldLines := splitLines(oldContent)
	newLines := splitLines(newContent)

	var buf strings.Builder
	buf.WriteString(fmt.Sprintf("--- a/%s\n", targetPath))
	buf.WriteString(fmt.Sprintf("+++ b/%s\n", targetPath))

	prefixLen := 0
	for prefixLen < len(oldLines) && prefixLen < len(newLines) && oldLines[prefixLen] == newLines[prefixLen] {
		prefixLen++
	}

	suffixLen := 0
	for suffixLen < len(oldLines)-prefixLen && suffixLen < len(newLines)-prefixLen &&
		oldLines[len(oldLines)-1-suffixLen] == newLines[len(newLines)-1-suffixLen] {
		suffixLen++
	}

	ctxStart := prefixLen - 3
	if ctxStart < 0 {
		ctxStart = 0
	}
	for i := ctxStart; i < prefixLen; i++ {
		buf.WriteString(" " + oldLines[i] + "\n")
	}

	oldHunkStart := ctxStart + 1
	oldHunkCount := (prefixLen - ctxStart) + (len(oldLines) - suffixLen - prefixLen)
	newHunkStart := ctxStart + 1
	newHunkCount := (prefixLen - ctxStart) + (len(newLines) - suffixLen - prefixLen)

	if oldHunkCount > 0 || newHunkCount > 0 {
		buf.WriteString(fmt.Sprintf("@@ -%d,%d +%d,%d @@\n", oldHunkStart, oldHunkCount, newHunkStart, newHunkCount))
	}

	for i := prefixLen; i < len(oldLines)-suffixLen; i++ {
		buf.WriteString("-" + oldLines[i] + "\n")
	}

	for i := prefixLen; i < len(newLines)-suffixLen; i++ {
		buf.WriteString("+" + newLines[i] + "\n")
	}

	for i := len(oldLines) - suffixLen; i < len(oldLines); i++ {
		buf.WriteString(" " + oldLines[i] + "\n")
	}

	return buf.String()
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	lines := strings.Split(s, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}