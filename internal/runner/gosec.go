package runner

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/FYFran/sentinel/internal/report"
)

// GosecIssue matches gosec JSON output structure.
type GosecIssue struct {
	Severity   string `json:"severity"`
	Confidence string `json:"confidence"`
	CWE        struct {
		ID  string `json:"id"`
		URL string `json:"url"`
	} `json:"cwe"`
	RuleID   string `json:"rule_id"`
	Details  string `json:"details"`
	File     string `json:"file"`
	Line     string `json:"line"`
	Code     string `json:"code"`
}

type gosecOutput struct {
	Issues []GosecIssue `json:"Issues"`
}

// RunGosec runs gosec on a Go project.
func RunGosec(target string) ([]report.Finding, error) {
	if !toolAvailable("gosec") {
		return nil, nil
	}

	outFile := filepath.Join(os.TempDir(), "sentinel-gosec.json")
	args := []string{
		"-fmt=json",
		"-out=" + outFile,
		"-quiet",
		"-exclude=G104", // Errors not checked — too noisy, not always security
		"./...",
	}
	cmd := exec.Command("gosec", args...)
	cmd.Dir = target
	_, _ = cmd.CombinedOutput() // gosec exits 1 when issues found

	defer os.Remove(outFile)
	data, err := os.ReadFile(outFile)
	if err != nil {
		return []report.Finding{}, nil // gosec might not have written output
	}

	var output gosecOutput
	if err := json.Unmarshal(data, &output); err != nil {
		return nil, fmt.Errorf("gosec parse: %w", err)
	}

	var findings []report.Finding
	for _, iss := range output.Issues {
		line, _ := strconv.Atoi(iss.Line)
		fp := normPath(iss.File)
		// Make path relative to target
		if abs, err := filepath.Abs(target); err == nil {
			if rel, err := filepath.Rel(abs, fp); err == nil {
				fp = normPath(rel)
			}
		}

		findings = append(findings, report.Finding{
			ID:          fmt.Sprintf("gosec-%s-%s-%s", iss.RuleID, fp, iss.Line),
			Tool:        "gosec",
			Severity:    mapGosecSeverity(iss.Severity),
			Category:    mapGosecCategory(iss.RuleID),
			Title:       fmt.Sprintf("%s: %s", iss.RuleID, iss.Details),
			CWE:         mapGosecCWE(iss),
			FilePath:    fp,
			File:        fp,
			LineNumber:  line,
			Line:        iss.Line,
			CodeSnippet: iss.Code,
			Code:        iss.Code,
			Message:     iss.Details,
			Confidence:  report.ConfidenceNeedsReview,
		})
	}
	return findings, nil
}

func mapGosecSeverity(s string) report.Severity {
	switch strings.ToUpper(s) {
	case "HIGH":
		return report.SevHigh
	case "MEDIUM":
		return report.SevMedium
	default:
		return report.SevLow
	}
}

func mapGosecCategory(ruleID string) string {
	switch ruleID {
	case "G101", "G106":
		return "hardcoded-secret"
	case "G102", "G109", "G110":
		return "sql-injection" // or code-injection
	case "G103":
		return "command-injection"
	case "G104":
		return "security" // error handling
	case "G201", "G202", "G203", "G204":
		return "command-injection" // command/shell injection
	case "G301", "G302", "G303", "G304", "G305", "G306":
		return "path-traversal"
	case "G401", "G402", "G403", "G404", "G405":
		return "weak-crypto"
	case "G501", "G502", "G503", "G504", "G505":
		return "weak-crypto" // blocklist imports
	case "G601":
		return "security" // memory aliasing
	default:
		return "security"
	}
}

// RunSemgrepTrailOfBits runs semgrep with Trail of Bits Go rules (15 rules).
// Supplements gosec with additional security patterns not covered by gosec.
func RunSemgrepTrailOfBits(target string) ([]report.Finding, error) {
	if !toolAvailable("semgrep") {
		return nil, nil
	}

	findings, err := runSemgrep("scan",
		"--config", "p/trailofbits",
		"--json",
		"--quiet",
		"--no-git-ignore",
		target,
	)
	if err != nil {
		return []report.Finding{}, err
	}
	for i := range findings {
		findings[i].Tool = "semgrep-go"
	}
	return findings, nil
}

func mapGosecCWE(iss GosecIssue) string {
	if iss.CWE.ID != "" {
		return "CWE-" + iss.CWE.ID
	}
	return ""
}

