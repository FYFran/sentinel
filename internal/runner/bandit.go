package runner

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/FYFran/sentinel/internal/report"
)

// BanditFinding is a single Bandit JSON output item.
type BanditFinding struct {
	Filename     string `json:"filename"`
	LineNumber   int    `json:"line_number"`
	IssueText    string `json:"issue_text"`
	IssueSeverity string `json:"issue_severity"`
	IssueConfidence string `json:"issue_confidence"`
	TestID       string `json:"test_id"`
	TestName     string `json:"test_name"`
	Code         string `json:"code"`
	MoreInfo     string `json:"more_info"`
	CWE          struct {
		ID   int    `json:"id"`
		Link string `json:"link"`
	} `json:"cwe"`
}

// BanditOutput is the top-level Bandit JSON structure.
type BanditOutput struct {
	Results []BanditFinding `json:"results"`
	Metrics struct {
		Totals map[string]int `json:"_totals"`
	} `json:"metrics"`
}

// RunBandit runs bandit security scanner on a Python project.
func RunBandit(target string) ([]report.Finding, error) {
	if !toolAvailable("bandit") {
		return nil, nil
	}

	args := []string{
		"-r", target,
		"-f", "json",
		"-q",
		"-s", "B404,B603,B108", // exclude noisy/low-value rules
	}
	cmd := exec.Command("bandit", args...)
	out, err := cmd.Output() // stdout only — stderr warnings corrupt JSON
	if err != nil {
		raw := strings.TrimSpace(string(out))
		if raw == "" {
			return []report.Finding{}, nil
		}
		return parseBanditOutput(out)
	}
	return parseBanditOutput(out)
}

func parseBanditOutput(raw []byte) ([]report.Finding, error) {
	raw = stripBOM(raw)
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return []report.Finding{}, nil
	}

	var output BanditOutput
	if err := json.Unmarshal(raw, &output); err != nil {
		return []report.Finding{}, fmt.Errorf("bandit parse: %w", err)
	}

	var findings []report.Finding
	ruleCounts := make(map[string]int) // per-rule raw count for noise analysis
	for _, r := range output.Results {
		sev := mapBanditSeverity(r.IssueSeverity)
		cat := mapBanditCategory(r.TestID)
		cwe := fmt.Sprintf("CWE-%d", r.CWE.ID)
		if r.CWE.ID == 0 {
			cwe = ""
		}

		ruleCounts[r.TestID]++

		fp := normPath(r.Filename)
		findings = append(findings, report.Finding{
			ID:          fmt.Sprintf("bandit-%s-%s-%d", r.TestID, fp, r.LineNumber),
			Tool:        "bandit",
			Severity:    sev,
			Category:    cat,
			Title:       fmt.Sprintf("%s: %s", r.TestID, r.IssueText),
			CWE:         cwe,
			FilePath:    fp,
			File:        fp,
			LineNumber:  r.LineNumber,
			Line:        fmt.Sprintf("%d", r.LineNumber),
			CodeSnippet: r.Code,
			Code:        r.Code,
			Message:     r.IssueText,
			Confidence:  report.ConfidenceNeedsReview,
		})
	}

	// Debug: log per-rule noise statistics (set SENTINEL_DEBUG=1 to enable)
	if os.Getenv("SENTINEL_DEBUG") == "1" && len(ruleCounts) > 0 {
		type ruleStat struct {
			id    string
			count int
		}
		var stats []ruleStat
		for id, count := range ruleCounts {
			stats = append(stats, ruleStat{id, count})
		}
		// Sort descending by count
		for i := 0; i < len(stats); i++ {
			for j := i + 1; j < len(stats); j++ {
				if stats[j].count > stats[i].count {
					stats[i], stats[j] = stats[j], stats[i]
				}
			}
		}
		fmt.Fprintf(os.Stderr, "[sentinel] bandit raw stats (%d rules, %d total):\n", len(stats), len(findings))
		for _, s := range stats {
			fmt.Fprintf(os.Stderr, "  %s: %d\n", s.id, s.count)
		}
	}

	return findings, nil
}

func mapBanditSeverity(s string) report.Severity {
	switch strings.ToUpper(s) {
	case "HIGH":
		return report.SevHigh
	case "MEDIUM":
		return report.SevMedium
	case "LOW":
		return report.SevLow
	default:
		return report.SevLow
	}
}

func mapBanditCategory(testID string) string {
	switch {
	case strings.HasPrefix(testID, "B1") || strings.HasPrefix(testID, "B2"):
		return "command-injection"
	case strings.HasPrefix(testID, "B3"):
		return "weak-crypto"
	case strings.HasPrefix(testID, "B4") || strings.HasPrefix(testID, "B5"):
		return "hardcoded-secret"
	case strings.HasPrefix(testID, "B6"):
		return "insecure-deserialization"
	case strings.HasPrefix(testID, "B7"):
		return "sql-injection"
	default:
		return "security"
	}
}
