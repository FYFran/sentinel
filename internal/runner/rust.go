// Package runner: Rust security scanner adapter.
//
// Rust SAST ecosystem is immature — no open-source source-code SAST tool exists.
// cargo-audit covers dependency vulnerability detection via RustSec advisory DB.
// cargo-deny is the fallback if cargo-audit crashes on CVSS 4.0 advisories.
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

// CargoAuditOutput matches cargo-audit --json output structure.
type CargoAuditOutput struct {
	Vulnerabilities struct {
		List []CargoAuditVuln `json:"list"`
	} `json:"vulnerabilities"`
}

// CargoAuditVuln represents a single vulnerability from cargo-audit.
type CargoAuditVuln struct {
	Advisory struct {
		ID          string `json:"id"`
		Package     string `json:"package"`
		Title       string `json:"title"`
		Description string `json:"description"`
		URL         string `json:"url"`
		Cvss        string `json:"cvss"`
	} `json:"advisory"`
	Package struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"package"`
}

// RunCargoAudit runs cargo-audit on a Rust project to detect dependency CVEs.
// Falls back to cargo-deny if cargo-audit crashes (CVSS 4.0 compatibility).
func RunCargoAudit(target string) ([]report.Finding, error) {
	lockFile := filepath.Join(target, "Cargo.lock")
	if _, err := os.Stat(lockFile); os.IsNotExist(err) {
		return nil, nil // Not a Rust project with dependencies
	}

	if !toolAvailable("cargo") {
		return nil, nil
	}

	// Try cargo-audit first (fast, focused)
	findings, err := runCargoAuditJSON(target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[sentinel] cargo-audit failed: %v — trying cargo-deny fallback\n", err)
		// Fallback: cargo-deny (handles CVSS 4.0)
		return runCargoDeny(target)
	}
	return findings, nil
}

func runCargoAuditJSON(target string) ([]report.Finding, error) {
	args := []string{"audit", "--json"}
	cmd := exec.Command("cargo", args...)
	cmd.Dir = target
	out, err := cmd.Output()
	// cargo-audit exits 1 when vulnerabilities found
	if err != nil && len(out) == 0 {
		return []report.Finding{}, fmt.Errorf("cargo-audit: %w", err)
	}
	if len(out) == 0 {
		return []report.Finding{}, nil
	}

	var output CargoAuditOutput
	if jsonErr := json.Unmarshal(out, &output); jsonErr != nil {
		return []report.Finding{}, fmt.Errorf("cargo-audit parse: %w", jsonErr)
	}

	var findings []report.Finding
	for _, v := range output.Vulnerabilities.List {
		sev := mapRustSecSeverity(v.Advisory.Cvss)
		findings = append(findings, report.Finding{
			ID:          fmt.Sprintf("cargo-audit-%s-%s", v.Advisory.ID, v.Package.Name),
			Tool:        "cargo-audit",
			Severity:    sev,
			Category:    "vulnerable-dependency",
			Title:       fmt.Sprintf("%s: %s", v.Advisory.ID, v.Advisory.Title),
			FilePath:    "Cargo.lock",
			File:        "Cargo.lock",
			LineNumber:  0,
			Line:        "0",
			Message:     fmt.Sprintf("%s@%s: %s — %s", v.Package.Name, v.Package.Version, v.Advisory.Title, v.Advisory.URL),
			CWE:         "CWE-1104", // Use of vulnerable dependency
			Confidence:  report.ConfidenceConfirmed,
		})
	}
	return findings, nil
}

// runCargoDeny runs cargo-deny as a fallback when cargo-audit fails.
func runCargoDeny(target string) ([]report.Finding, error) {
	if !toolAvailable("cargo-deny") {
		return []report.Finding{}, fmt.Errorf("cargo-deny not installed — install with: cargo install cargo-deny")
	}

	args := []string{"check", "advisories"}
	cmd := exec.Command("cargo-deny", args...)
	cmd.Dir = target
	out, err := cmd.Output()
	if err != nil && len(out) == 0 {
		return []report.Finding{}, fmt.Errorf("cargo-deny: %w", err)
	}

	// cargo-deny output is human-readable, parse key lines
	var findings []report.Finding
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "RUSTSEC-") {
			findings = append(findings, report.Finding{
				ID:         fmt.Sprintf("cargo-deny-%d", len(findings)),
				Tool:       "cargo-deny",
				Severity:   report.SevHigh,
				Category:   "vulnerable-dependency",
				Title:      strings.TrimSpace(line),
				FilePath:   "Cargo.lock",
				File:       "Cargo.lock",
				LineNumber: 0,
				Line:       "0",
				Message:    strings.TrimSpace(line),
				Confidence: report.ConfidenceNeedsReview,
			})
		}
	}
	return findings, nil
}

func mapRustSecSeverity(cvss string) report.Severity {
	cvss = strings.TrimSpace(cvss)
	switch {
	case cvss == "":
		return report.SevMedium
	case strings.HasPrefix(cvss, "9."), strings.HasPrefix(cvss, "10."):
		return report.SevCritical
	case strings.HasPrefix(cvss, "7."), strings.HasPrefix(cvss, "8."):
		return report.SevHigh
	case strings.HasPrefix(cvss, "4."), strings.HasPrefix(cvss, "5."), strings.HasPrefix(cvss, "6."):
		return report.SevMedium
	default:
		return report.SevLow
	}
}
