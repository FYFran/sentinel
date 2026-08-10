// Package runner: PHP security scanner adapters.
//
// semgrep p/php — 40+ PHP security rules (SQLi, XSS, deserialization, weak crypto)
// composer audit  — dependency vulnerability check (PHP Security Advisories Database)
package runner

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/FYFran/sentinel/internal/report"
)

// ── Semgrep PHP ──

// RunSemgrepPHP runs semgrep with PHP rules on the target directory.
func RunSemgrepPHP(target string) ([]report.Finding, error) {
	if !toolAvailable("semgrep") {
		return nil, nil
	}

	findings, err := runSemgrep("scan",
		"--config", "p/php",
		"--json",
		"--quiet",
		"--no-git-ignore",
		target,
	)
	if err != nil {
		return []report.Finding{}, err
	}
	for i := range findings {
		findings[i].Tool = "semgrep-php"
	}
	return findings, nil
}

// ── Composer Audit ──

// ComposerAuditAdvisory matches composer audit --format json output.
type ComposerAuditAdvisory struct {
	AdvisoryID  string `json:"advisoryId"`
	PackageName string `json:"packageName"`
	Title       string `json:"title"`
	CVE         string `json:"cve"`
	Link        string `json:"link"`
}

// ComposerAuditOutput is the top-level composer audit JSON structure.
type ComposerAuditOutput struct {
	Advisories map[string][]ComposerAuditAdvisory `json:"advisories"`
}

// RunComposerAudit runs composer audit to check for dependency CVEs.
func RunComposerAudit(target string) ([]report.Finding, error) {
	lockFile := filepath.Join(target, "composer.lock")
	if _, err := os.Stat(lockFile); os.IsNotExist(err) {
		return nil, nil // No composer.lock, skip
	}

	if !toolAvailable("composer") {
		return nil, nil
	}

	args := []string{"audit", "--format", "json"}
	cmd := exec.Command("composer", args...)
	cmd.Dir = target
	out, err := cmd.Output()
	// composer audit exits 1 when advisories found
	if err != nil && len(out) == 0 {
		return []report.Finding{}, fmt.Errorf("composer-audit: %w", err)
	}
	if len(out) == 0 {
		return []report.Finding{}, nil
	}

	return parseComposerAuditJSON(out)
}

func parseComposerAuditJSON(raw []byte) ([]report.Finding, error) {
	raw = stripBOM(raw)
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" || s == "[]" {
		return []report.Finding{}, nil
	}

	var output ComposerAuditOutput
	if err := json.Unmarshal(raw, &output); err != nil {
		return []report.Finding{}, fmt.Errorf("composer-audit parse: %w", err)
	}

	var findings []report.Finding
	for pkg, advisories := range output.Advisories {
		for _, adv := range advisories {
			cwe := ""
			if adv.CVE != "" {
				cwe = adv.CVE
			}
			findings = append(findings, report.Finding{
				ID:          fmt.Sprintf("composer-%s-%s", adv.AdvisoryID, pkg),
				Tool:        "composer-audit",
				Severity:    report.SevHigh,
				Category:    "vulnerable-dependency",
				Title:       fmt.Sprintf("%s: %s", adv.AdvisoryID, adv.Title),
				FilePath:    "composer.lock",
				File:        "composer.lock",
				LineNumber:  0,
				Line:        "0",
				Message:     fmt.Sprintf("%s: %s — %s", pkg, adv.Title, adv.Link),
				CWE:         cwe,
				Confidence:  report.ConfidenceConfirmed,
			})
		}
	}
	return findings, nil
}
