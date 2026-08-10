package runner

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/FYFran/sentinel/internal/report"
)

// SemgrepFinding is a single semgrep JSON output item.
type SemgrepFinding struct {
	CheckID string `json:"check_id"`
	Path    string `json:"path"`
	Start   struct {
		Line   int `json:"line"`
		Col    int `json:"col"`
		Offset int `json:"offset"`
	} `json:"start"`
	End struct {
		Line   int `json:"line"`
		Col    int `json:"col"`
		Offset int `json:"offset"`
	} `json:"end"`
	Extra struct {
		Message  string `json:"message"`
		Severity string `json:"severity"`
		Lines    string `json:"lines"`
		Metadata struct {
			CWE      interface{} `json:"cwe"`
			Category string      `json:"category"`
		} `json:"metadata"`
	} `json:"extra"`
}

// SemgrepOutput is the top-level semgrep JSON structure.
type SemgrepOutput struct {
	Results []SemgrepFinding `json:"results"`
	Errors  []struct {
		Message string `json:"message"`
	} `json:"errors"`
}

// RunSemgrepJS runs semgrep with JS/TS rules on the target directory.
func RunSemgrepJS(target string) ([]report.Finding, error) {
	if !toolAvailable("semgrep") {
		return nil, nil
	}
	findings, err := runSemgrep("scan",
		"--config", "p/javascript",
		"--config", "p/typescript",
		"--json",
		"--no-git-ignore",
		"--quiet",
		target,
	)
	if err != nil {
		return []report.Finding{}, err
	}
	for i := range findings {
		findings[i].Tool = "semgrep-js"
	}
	return findings, nil
}

func parseSemgrepOutput(raw []byte) ([]report.Finding, error) {
	raw = stripBOM(raw)
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return []report.Finding{}, nil
	}

	var output SemgrepOutput
	if err := json.Unmarshal(raw, &output); err != nil {
		return nil, fmt.Errorf("semgrep parse: %w", err)
	}

	var findings []report.Finding
	for _, r := range output.Results {
		cwe := extractCWE(r.Extra.Metadata.CWE)
		sev := mapSemgrepSeverity(r.Extra.Severity)
		category := r.Extra.Metadata.Category
		if category == "" || category == "security" {
			// "security" is too generic — try to infer a specific category
			if inferred := inferCategory(r.CheckID); inferred != "security" {
				category = inferred
			}
		}

		fp := normPath(r.Path)
		findings = append(findings, report.Finding{
			ID:          fmt.Sprintf("semgrep-%s-%s-%d", r.CheckID, fp, r.Start.Line),
			Tool:        "semgrep",
			Severity:    sev,
			Category:    category,
			Title:       r.CheckID,
			CWE:         cwe,
			FilePath:    fp,
			File:        fp,
			LineNumber:  r.Start.Line,
			Line:        fmt.Sprintf("%d", r.Start.Line),
			CodeSnippet: r.Extra.Lines,
			Code:        r.Extra.Lines,
			Message:     r.Extra.Message,
			Confidence:  report.ConfidenceNeedsReview,
		})
	}
	return findings, nil
}

func mapSemgrepSeverity(s string) report.Severity {
	switch strings.ToUpper(s) {
	case "ERROR":
		return report.SevCritical
	case "WARNING":
		return report.SevHigh
	case "INFO":
		return report.SevInfo
	default:
		return report.SevLow
	}
}

func extractCWE(cwe interface{}) string {
	switch v := cwe.(type) {
	case string:
		return v
	case []interface{}:
		if len(v) > 0 {
			if s, ok := v[0].(string); ok {
				return s
			}
		}
	}
	return ""
}

func inferCategory(checkID string) string {
	lower := strings.ToLower(checkID)
	switch {
	case strings.Contains(lower, "sql") || strings.Contains(lower, "sqli"):
		return "sql-injection"
	case strings.Contains(lower, "xss") || strings.Contains(lower, "cross-site"):
		return "xss"
	case strings.Contains(lower, "cors"):
		return "cors-misconfig"
	case strings.Contains(lower, "jwt"):
		return "jwt-misconfig"
	case strings.Contains(lower, "injection") || strings.Contains(lower, "eval"):
		return "code-injection"
	case strings.Contains(lower, "hash") || strings.Contains(lower, "md5") || strings.Contains(lower, "sha1") || strings.Contains(lower, "crypto"):
		return "weak-crypto"
	case strings.Contains(lower, "path") || strings.Contains(lower, "traversal"):
		return "path-traversal"
	case strings.Contains(lower, "csrf"):
		return "csrf"
	case strings.Contains(lower, "ssrf"):
		return "ssrf"
	case strings.Contains(lower, "redirect"):
		return "open-redirect"
	case strings.Contains(lower, "deserial"):
		return "insecure-deserialization"
	case strings.Contains(lower, "pickle"):
		return "insecure-deserialization"
	default:
		return "security"
	}
}

// RunSemgrepVibe runs semgrep with Sentinel custom Vibe rules.
func RunSemgrepVibe(target string) ([]report.Finding, error) {
	if !toolAvailable("semgrep") {
		return nil, nil
	}

	rulesPath := findRulesFile()
	if rulesPath == "" {
		return nil, nil
	}

	findings, err := runSemgrep("scan",
		"--config", rulesPath,
		"--json",
		"--no-git-ignore",
		"--quiet",
		target,
	)
	if err != nil {
		return []report.Finding{}, err
	}
	for i := range findings {
		findings[i].Tool = "semgrep-js"
	}
	return findings, nil
}

// findRulesFile locates the sentinel-vibe.yaml rules file.
func findRulesFile() string {
	candidates := []string{
		"rules/sentinel-vibe.yaml",
		"../rules/sentinel-vibe.yaml",
		"../../rules/sentinel-vibe.yaml",
	}
	for _, p := range candidates {
		if fileExists(p) {
			return p
		}
	}
	if exe, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(exe), "rules", "sentinel-vibe.yaml")
		if fileExists(p) {
			return p
		}
	}
	return ""
}
