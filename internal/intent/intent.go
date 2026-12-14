// Package intent loads and validates IntentGuard intent documents
// (markdown files with YAML frontmatter) from the intents directory.
package intent

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/rserva/intentguard/internal/config"
)

// JourneyStep is a single step of a journey intent.
type JourneyStep struct {
	ID      string `yaml:"id" json:"id"`
	Actor   string `yaml:"actor" json:"actor"`
	Action  string `yaml:"action" json:"action"`
	Expects string `yaml:"expects" json:"expects"`
}

// CheckSpec is a single verification check attached to an intent.
type CheckSpec struct {
	ID          string `yaml:"id" json:"id"`
	Engine      string `yaml:"engine" json:"engine"`
	Policy      string `yaml:"policy" json:"policy"`
	Expr        string `yaml:"expr" json:"expr"`
	Query       string `yaml:"query" json:"query"`
	Description string `yaml:"description" json:"description"`
	Rubric      string `yaml:"rubric" json:"rubric"`
	MockExpect  string `yaml:"mock_expect" json:"mock_expect"`
}

// IntentDoc is a parsed intent document: YAML frontmatter plus markdown body.
type IntentDoc struct {
	Kind       string        `yaml:"kind"`
	ID         string        `yaml:"id"`
	Title      string        `yaml:"title"`
	Status     string        `yaml:"status"`
	Severity   string        `yaml:"severity"`
	Owners     []string      `yaml:"owners"`
	Scope      []string      `yaml:"scope"`
	Invariants []string      `yaml:"invariants"`
	Steps      []JourneyStep `yaml:"steps"`
	Checks     []CheckSpec   `yaml:"checks"`

	// Body is the trimmed markdown body following the closing frontmatter delimiter.
	Body string `yaml:"-"`
	// FilePath is the repo-relative, slash-normalized path of the source file.
	FilePath string `yaml:"-"`
}

// ParseFile reads a markdown intent file, splits its YAML frontmatter
// (delimited by --- on the first line and a closing --- line, handling both
// \r\n and \n), unmarshals it into an IntentDoc, and applies defaults.
func ParseFile(repoRoot, filePath string) (*IntentDoc, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("read intent file %s: %w", filePath, err)
	}

	content := strings.ReplaceAll(string(data), "\r\n", "\n")
	lines := strings.Split(content, "\n")

	if len(lines) == 0 || strings.TrimSpace(lines[0]) != "---" {
		return nil, fmt.Errorf("intent file %s: missing YAML frontmatter (first line must be ---)", filePath)
	}

	closeIdx := -1
	for i := 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "---" {
			closeIdx = i
			break
		}
	}
	if closeIdx == -1 {
		return nil, fmt.Errorf("intent file %s: unterminated YAML frontmatter (missing closing ---)", filePath)
	}

	frontmatter := strings.Join(lines[1:closeIdx], "\n")
	body := strings.TrimSpace(strings.Join(lines[closeIdx+1:], "\n"))

	doc := &IntentDoc{}
	if err := yaml.Unmarshal([]byte(frontmatter), doc); err != nil {
		return nil, fmt.Errorf("intent file %s: invalid YAML frontmatter: %w", filePath, err)
	}

	doc.Body = body
	doc.FilePath = normalizeRepoPath(repoRoot, filePath)

	if doc.Severity == "" {
		doc.Severity = "error"
	}
	if doc.Status == "" {
		doc.Status = "active"
	}

	return doc, nil
}

// LoadAll walks <repoRoot>/<intentsDir> recursively for .md files (skipping
// README.md), parses each as an intent document, and returns them sorted
// deterministically by ID. A clear error is returned if any file under the
// intents directory has invalid frontmatter.
func LoadAll(repoRoot, intentsDir string) ([]*IntentDoc, error) {
	dir := filepath.Join(repoRoot, intentsDir)
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("intents directory not found: %s", dir)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("intents path is not a directory: %s", dir)
	}

	var docs []*IntentDoc
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if strings.ToLower(filepath.Ext(d.Name())) != ".md" {
			return nil
		}
		if strings.ToLower(d.Name()) == "readme.md" {
			return nil
		}
		doc, err := ParseFile(repoRoot, path)
		if err != nil {
			return err
		}
		docs = append(docs, doc)
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(docs, func(i, j int) bool {
		return docs[i].ID < docs[j].ID
	})
	return docs, nil
}

// ValidateAll validates a loaded set of intent documents: required fields,
// allowed enum values, ID uniqueness, check spec validity (engine, required
// fields, policy file existence, check ID uniqueness), and that journey
// intents only reference invariants present in the loaded set.
func ValidateAll(repoRoot string, docs []*IntentDoc) error {
	absRepo, err := filepath.Abs(repoRoot)
	if err != nil {
		return fmt.Errorf("resolving repository root: %w", err)
	}
	resolvedRepo, err := filepath.EvalSymlinks(absRepo)
	if err != nil {
		resolvedRepo = absRepo
	}

	byID := make(map[string]*IntentDoc, len(docs))
	for _, doc := range docs {
		if doc == nil {
			return fmt.Errorf("nil intent document")
		}
		if strings.TrimSpace(doc.ID) == "" {
			return fmt.Errorf("intent at %s: missing required field id", doc.FilePath)
		}
		if strings.TrimSpace(doc.Title) == "" {
			return fmt.Errorf("intent %s: missing required field title", doc.ID)
		}
		switch doc.Kind {
		case "invariant", "journey":
		default:
			return fmt.Errorf("intent %s: invalid kind %q (must be one of: invariant, journey)", doc.ID, doc.Kind)
		}
		switch doc.Status {
		case "active", "draft", "deprecated":
		default:
			return fmt.Errorf("intent %s: invalid status %q (must be one of: active, draft, deprecated)", doc.ID, doc.Status)
		}
		switch doc.Severity {
		case "error", "warn":
		default:
			return fmt.Errorf("intent %s: invalid severity %q (must be one of: error, warn)", doc.ID, doc.Severity)
		}
		if prev, ok := byID[doc.ID]; ok {
			return fmt.Errorf("duplicate intent id %q (files %s and %s)", doc.ID, prev.FilePath, doc.FilePath)
		}
		byID[doc.ID] = doc
	}

	for _, doc := range docs {
		checkIDs := make(map[string]bool, len(doc.Checks))
		for _, c := range doc.Checks {
			if strings.TrimSpace(c.ID) == "" {
				return fmt.Errorf("intent %s: check with empty id (engine %q)", doc.ID, c.Engine)
			}
			if checkIDs[c.ID] {
				return fmt.Errorf("intent %s: duplicate check id %q", doc.ID, c.ID)
			}
			checkIDs[c.ID] = true

			switch c.Engine {
			case "cel":
				if c.Policy == "" && c.Expr == "" {
					return fmt.Errorf("intent %s check %s: engine cel requires policy or expr", doc.ID, c.ID)
				}
			case "rego":
				if c.Policy == "" {
					return fmt.Errorf("intent %s check %s: engine rego requires policy", doc.ID, c.ID)
				}
			case "agent":
				if c.Rubric == "" && doc.Body == "" {
					return fmt.Errorf("intent %s check %s: engine agent requires rubric or intent body", doc.ID, c.ID)
				}
			default:
				return fmt.Errorf("intent %s check %s: invalid engine %q (must be one of: cel, rego, agent)", doc.ID, c.ID, c.Engine)
			}

			if c.Policy != "" {
				if filepath.IsAbs(c.Policy) {
					return fmt.Errorf("intent %s check %s: policy path must be relative: %s", doc.ID, c.ID, c.Policy)
				}
				relPolicy, ok := config.NormalizeRelPath(repoRoot, c.Policy)
				if !ok {
					return fmt.Errorf("intent %s check %s: policy path escapes repository: %s", doc.ID, c.ID, c.Policy)
				}
				policyPath := filepath.Join(repoRoot, filepath.FromSlash(relPolicy))
				if _, err := os.Stat(policyPath); err != nil {
					return fmt.Errorf("intent %s check %s: policy file not found: %s", doc.ID, c.ID, c.Policy)
				}
				resolvedPolicy, err := filepath.EvalSymlinks(policyPath)
				if err == nil {
					if _, ok := config.NormalizeRelPath(resolvedRepo, resolvedPolicy); !ok {
						return fmt.Errorf("intent %s check %s: policy path resolves outside repository via symlink: %s", doc.ID, c.ID, c.Policy)
					}
				}
			}
		}
	}

	for _, doc := range docs {
		if doc.Kind != "journey" {
			continue
		}
		for _, inv := range doc.Invariants {
			ref, ok := byID[inv]
			if !ok {
				return fmt.Errorf("journey %s: references unknown invariant %q", doc.ID, inv)
			}
			if ref.Kind != "invariant" {
				return fmt.Errorf("journey %s: invariant reference %q has kind %q (must be invariant)", doc.ID, inv, ref.Kind)
			}
		}
	}

	return nil
}

// normalizeRepoPath converts filePath to a cleaned, slash-normalized path
// relative to repoRoot when possible, stripping any leading "./".
func normalizeRepoPath(repoRoot, filePath string) string {
	p := filePath
	if repoRoot != "" {
		if absRepo, err := filepath.Abs(repoRoot); err == nil {
			if absFile, err := filepath.Abs(filePath); err == nil {
				if rel, err := filepath.Rel(absRepo, absFile); err == nil {
					p = rel
				}
			}
		}
	}
	p = filepath.Clean(p)
	p = filepath.ToSlash(p)
	p = strings.TrimPrefix(p, "./")
	return p
}