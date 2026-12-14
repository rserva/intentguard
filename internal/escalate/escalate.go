package escalate

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/rserva/intentguard/internal/config"
	"github.com/rserva/intentguard/internal/intent"
	"github.com/rserva/intentguard/internal/lock"
)

// proposalIDRe matches well-formed proposal identifiers. Validating against it
// prevents path traversal (e.g. "../../etc/passwd") via caller-supplied IDs.
var proposalIDRe = regexp.MustCompile("^PROP-[A-Za-z0-9-]+$")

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

// validateProposalID rejects empty or malformed proposal IDs so that an ID can
// never be used to escape the proposals directory.
func validateProposalID(id string) error {
	if strings.TrimSpace(id) == "" {
		return fmt.Errorf("proposal id must not be empty")
	}
	if !proposalIDRe.MatchString(id) {
		return fmt.Errorf("invalid proposal id %q (must match %s)", id, proposalIDRe.String())
	}
	return nil
}

// rejectSymlinkPath refuses to operate on absPath when it is a symlink, or when
// its nearest existing ancestor directory resolves (after symlink evaluation)
// outside of the repository root.
func rejectSymlinkPath(repoRoot, absPath string) error {
	if strings.TrimSpace(absPath) == "" {
		return fmt.Errorf("empty path supplied for symlink check")
	}

	absRepo, err := filepath.Abs(repoRoot)
	if err != nil {
		return fmt.Errorf("resolving repository root %s: %w", repoRoot, err)
	}

	if info, err := os.Lstat(absPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("path %s is a symlink; refusing to operate on symlinked paths", absPath)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspecting path %s: %w", absPath, err)
	}

	// Walk up to the nearest existing ancestor directory.
	ancestor := filepath.Dir(absPath)
	for {
		info, err := os.Lstat(ancestor)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("ancestor directory %s is a symlink; refusing to operate on symlinked paths", ancestor)
			}
			break
		}
		if !os.IsNotExist(err) {
			return fmt.Errorf("inspecting ancestor directory %s: %w", ancestor, err)
		}
		parent := filepath.Dir(ancestor)
		if parent == ancestor {
			return fmt.Errorf("no existing ancestor directory found for %s", absPath)
		}
		ancestor = parent
	}

	resolvedRepo, err := filepath.EvalSymlinks(absRepo)
	if err != nil {
		return fmt.Errorf("resolving symlinks for repository root %s: %w", absRepo, err)
	}
	resolvedAncestor, err := filepath.EvalSymlinks(ancestor)
	if err != nil {
		return fmt.Errorf("resolving symlinks for %s: %w", ancestor, err)
	}

	rel, err := filepath.Rel(resolvedRepo, resolvedAncestor)
	if err != nil {
		return fmt.Errorf("path %s is outside the repository: %w", absPath, err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("path %s resolves outside the repository (%s resolves to %s)", absPath, ancestor, resolvedAncestor)
	}

	return nil
}

// isUnderDir reports whether relPath is dir or located inside dir.
func isUnderDir(repoRoot string, relPath, dir string) bool {
	dirNorm, ok := config.NormalizeRelPath(repoRoot, dir)
	if !ok {
		return false
	}
	return relPath == dirNorm || strings.HasPrefix(relPath, dirNorm+"/")
}

// validateIntentReference ensures that a proposal modifying an existing file
// references an intent that actually exists in the configured intents
// directory. New files under the intents directory may introduce new IDs.
func validateIntentReference(repoRoot string, cfg *config.Config, intentID, relPath string) error {
	intentsDir := filepath.Join(repoRoot, cfg.IntentsDir)
	info, err := os.Stat(intentsDir)
	if err != nil || !info.IsDir() {
		return nil
	}

	docs, err := intent.LoadAll(repoRoot, cfg.IntentsDir)
	if err != nil {
		return fmt.Errorf("loading intents to validate proposal: %w", err)
	}

	for _, doc := range docs {
		if doc != nil && doc.ID == intentID {
			return nil
		}
	}

	return fmt.Errorf("intent id %q does not match any known intent in %s", intentID, cfg.IntentsDir)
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
	if err := rejectSymlinkPath(repoRoot, absPath); err != nil {
		return nil, err
	}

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

	if baseSHA256 != "" || !isUnderDir(repoRoot, relPath, cfg.IntentsDir) {
		if err := validateIntentReference(repoRoot, cfg, intentID, relPath); err != nil {
			return nil, err
		}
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

	if err := lock.AppendAuditEvent(repoRoot, cfg.AuditLog, map[string]any{
		"timestamp":   time.Now().UTC().Format(time.RFC3339),
		"action":      "proposal_created",
		"actor":       proposedBy,
		"id":          p.ID,
		"intent_id":   intentID,
		"target_path": p.TargetPath,
		"rationale":   p.Rationale,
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
		if err := validateProposalID(id); err != nil {
			continue
		}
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
	if err := validateProposalID(id); err != nil {
		return nil, err
	}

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
	if err := validateProposalID(id); err != nil {
		return nil, err
	}

	p, err := GetProposal(repoRoot, cfg, id)
	if err != nil {
		return nil, err
	}

	if p.ID != id {
		return nil, fmt.Errorf("proposal ID mismatch: file %s contains ID %q", id, p.ID)
	}

	if p.Status != "open" {
		return nil, fmt.Errorf("proposal %s is not open (status: %s)", id, p.Status)
	}

	relPath, ok := config.NormalizeRelPath(repoRoot, p.TargetPath)
	if !ok {
		return nil, fmt.Errorf("target path %q is outside the repository", p.TargetPath)
	}

	protected, _ := cfg.IsProtectedPath(repoRoot, relPath)
	if !protected {
		return nil, fmt.Errorf("target path %q is not a protected path", relPath)
	}

	if relPath == cfg.Lockfile {
		return nil, fmt.Errorf("cannot apply proposal for lockfile %q; use 'lock' or 'approve' instead", cfg.Lockfile)
	}

	absPath := filepath.Join(repoRoot, relPath)
	if err := rejectSymlinkPath(repoRoot, absPath); err != nil {
		return nil, err
	}

	if p.BaseSHA256 == "" {
		if _, err := os.Stat(absPath); err == nil {
			return nil, fmt.Errorf("target file %s now exists but did not when proposal was created", relPath)
		}
	} else {
		data, err := os.ReadFile(absPath)
		if err != nil {
			return nil, fmt.Errorf("reading target file %s: %w", absPath, err)
		}
		hash := sha256.Sum256(data)
		currentSHA := hex.EncodeToString(hash[:])
		if currentSHA != p.BaseSHA256 {
			return nil, fmt.Errorf("target file %s has been modified since proposal was created (expected SHA256 %s, got %s)", relPath, p.BaseSHA256, currentSHA)
		}
	}

	origData, readErr := os.ReadFile(absPath)
	existed := readErr == nil
	if readErr != nil && !os.IsNotExist(readErr) {
		return nil, fmt.Errorf("reading target file %s: %w", absPath, readErr)
	}

	if err := os.MkdirAll(filepath.Dir(absPath), 0o755); err != nil {
		return nil, fmt.Errorf("creating parent directories for %s: %w", absPath, err)
	}
	if err := os.WriteFile(absPath, []byte(p.ProposedContent), 0o644); err != nil {
		return nil, fmt.Errorf("writing proposed content to %s: %w", absPath, err)
	}

	rollback := func(stage string, cause error) error {
		if rbErr := rollbackWrite(absPath, origData, existed); rbErr != nil {
			return fmt.Errorf("%s: %w (rollback failed: %v)", stage, cause, rbErr)
		}
		return fmt.Errorf("%s: %w (changes to %s rolled back)", stage, cause, relPath)
	}

	now := time.Now().UTC().Format(time.RFC3339)
	origProposal := *p
	p.Status = "approved"
	p.ReviewedBy = approver
	p.ReviewedAt = now
	p.ReviewNote = note

	if err := saveProposal(repoRoot, cfg, p); err != nil {
		return nil, rollback("saving updated proposal", err)
	}

	reason := fmt.Sprintf("Approved %s (%s): %s", p.ID, p.TargetPath, note)
	if _, err := lock.Seal(repoRoot, cfg, approver, reason); err != nil {
		if rbErr := rollbackWrite(absPath, origData, existed); rbErr != nil {
			return nil, fmt.Errorf("sealing lockfile: %v (rollback failed: %v)", err, rbErr)
		}
		if saveErr := saveProposal(repoRoot, cfg, &origProposal); saveErr != nil {
			return nil, fmt.Errorf("sealing lockfile: %v (proposal restore failed: %v)", err, saveErr)
		}
		return nil, fmt.Errorf("sealing lockfile: %v (changes to %s rolled back)", err, relPath)
	}

	if err := lock.AppendAuditEvent(repoRoot, cfg.AuditLog, map[string]any{
		"timestamp":   time.Now().UTC().Format(time.RFC3339),
		"action":      "proposal_approved",
		"actor":       approver,
		"id":          p.ID,
		"intent_id":   p.IntentID,
		"target_path": p.TargetPath,
		"note":        note,
	}); err != nil {
		return nil, fmt.Errorf("appending audit event: %w", err)
	}

	return p, nil
}

// rollbackWrite restores absPath to its pre-approval state: the original
// contents if the file existed, or removal if it did not.
func rollbackWrite(absPath string, origData []byte, existed bool) error {
	if existed {
		if err := os.WriteFile(absPath, origData, 0o644); err != nil {
			return fmt.Errorf("restoring original content of %s: %w", absPath, err)
		}
		return nil
	}
	if err := os.Remove(absPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("removing newly created %s: %w", absPath, err)
	}
	return nil
}

// RejectProposal rejects a proposal.
func RejectProposal(repoRoot string, cfg *config.Config, id, reviewer, reason string) (*Proposal, error) {
	if reviewer == "" {
		return nil, fmt.Errorf("reviewer must not be empty")
	}
	if err := validateProposalID(id); err != nil {
		return nil, err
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

	if err := lock.AppendAuditEvent(repoRoot, cfg.AuditLog, map[string]any{
		"timestamp":   time.Now().UTC().Format(time.RFC3339),
		"action":      "proposal_rejected",
		"actor":       reviewer,
		"id":          p.ID,
		"intent_id":   p.IntentID,
		"target_path": p.TargetPath,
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
	if err := validateProposalID(p.ID); err != nil {
		return err
	}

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

// markdownFenceFor returns a code fence at least three backticks long and
// strictly longer than the longest contiguous run of backticks in s.
func markdownFenceFor(s string) string {
	maxRun := 0
	run := 0
	for _, r := range s {
		if r == '`' {
			run++
			if run > maxRun {
				maxRun = run
			}
		} else {
			run = 0
		}
	}
	length := maxRun + 1
	if length < 3 {
		length = 3
	}
	return strings.Repeat("`", length)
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
		diffFence := markdownFenceFor(p.DiffPreview)
		buf.WriteString("## Diff Preview\n\n")
		buf.WriteString(diffFence + "diff\n")
		buf.WriteString(p.DiffPreview)
		buf.WriteString("\n" + diffFence + "\n\n")
	}

	fence := markdownFenceFor(p.ProposedContent)
	buf.WriteString("## Proposed Content\n\n")
	buf.WriteString(fence + "\n")
	buf.WriteString(p.ProposedContent)
	buf.WriteString("\n" + fence + "\n")

	return buf.String()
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

	trailingCtx := suffixLen
	if trailingCtx > 3 {
		trailingCtx = 3
	}

	oldHunkStart := ctxStart + 1
	oldHunkCount := (prefixLen - ctxStart) + (len(oldLines) - suffixLen - prefixLen) + trailingCtx
	newHunkStart := ctxStart + 1
	newHunkCount := (prefixLen - ctxStart) + (len(newLines) - suffixLen - prefixLen) + trailingCtx

	if oldHunkCount > 0 || newHunkCount > 0 {
		buf.WriteString(fmt.Sprintf("@@ -%d,%d +%d,%d @@\n", oldHunkStart, oldHunkCount, newHunkStart, newHunkCount))
	}

	for i := ctxStart; i < prefixLen; i++ {
		buf.WriteString(" " + oldLines[i] + "\n")
	}

	for i := prefixLen; i < len(oldLines)-suffixLen; i++ {
		buf.WriteString("-" + oldLines[i] + "\n")
	}

	for i := prefixLen; i < len(newLines)-suffixLen; i++ {
		buf.WriteString("+" + newLines[i] + "\n")
	}

	for i := len(oldLines) - suffixLen; i < len(oldLines)-suffixLen+trailingCtx; i++ {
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