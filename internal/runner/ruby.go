// Package runner: Ruby security scanner adapters.
//
// Brakeman — Rails-specific SAST with ~100+ security checks (SQLi, XSS, command injection, etc.)
// Semgrep p/ruby — general Ruby security rules for non-Rails projects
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

// ── Brakeman ──

// BrakemanWarning matches brakeman JSON output structure.
type BrakemanWarning struct {
	WarningType string `json:"warning_type"`
	WarningCode int    `json:"warning_code"`
	Fingerprint string `json:"fingerprint"`
	CheckName   string `json:"check_name"`
	Message     string `json:"message"`
	File        string `json:"file"`
	Line        int    `json:"line"`
	Confidence  string `json:"confidence"`
}

// BrakemanOutput is the top-level brakeman JSON structure.
type BrakemanOutput struct {
	Warnings []BrakemanWarning `json:"warnings"`
}

// RunBrakeman runs brakeman on a Ruby/Rails project.
func RunBrakeman(target string) ([]report.Finding, error) {
	if !toolAvailable("brakeman") {
		return nil, nil
	}

	// Check if this is a Rails project (has app/ directory with controllers/models)
	if !isRailsProject(target) {
		return []report.Finding{}, nil // Skip non-Rails Ruby projects — brakeman won't work
	}

	outFile := filepath.Join(os.TempDir(), "sentinel-brakeman.json")
	args := []string{
		"-f", "json",
		"-o", outFile,
		"-q",
		"--no-summary",
		target,
	}
	cmd := exec.Command("brakeman", args...)
	_, err := cmd.Output() // brakeman writes to file, stderr suppressed
	defer os.Remove(outFile)

	// brakeman exits non-zero when warnings found — check file
	data, readErr := os.ReadFile(outFile)
	if readErr != nil {
		if err != nil {
			return []report.Finding{}, fmt.Errorf("brakeman: %w", err)
		}
		return []report.Finding{}, nil
	}

	return parseBrakemanJSON(data)
}

func parseBrakemanJSON(raw []byte) ([]report.Finding, error) {
	raw = stripBOM(raw)

	var output BrakemanOutput
	if err := json.Unmarshal(raw, &output); err != nil {
		return nil, fmt.Errorf("brakeman parse: %w", err)
	}

	var findings []report.Finding
	for _, w := range output.Warnings {
		fp := normPath(w.File)
		findings = append(findings, report.Finding{
			ID:          fmt.Sprintf("brakeman-%s-%s-%d", w.CheckName, fp, w.Line),
			Tool:        "brakeman",
			Severity:    mapBrakemanSeverity(w.Confidence),
			Category:    mapBrakemanCategory(w.WarningType),
			Title:       fmt.Sprintf("%s: %s", w.WarningType, w.Message),
			FilePath:    fp,
			File:        fp,
			LineNumber:  w.Line,
			Line:        fmt.Sprintf("%d", w.Line),
			CodeSnippet: "",
			Message:     w.Message,
			Confidence:  mapBrakemanConfidence(w.Confidence),
		})
	}
	return findings, nil
}

func isRailsProject(target string) bool {
	indicators := []string{
		filepath.Join(target, "app", "controllers"),
		filepath.Join(target, "app", "models"),
		filepath.Join(target, "config", "application.rb"),
	}
	for _, p := range indicators {
		if info, err := os.Stat(p); err == nil {
			if info.IsDir() || info.Mode().IsRegular() {
				return true
			}
		}
	}
	return false
}

func mapBrakemanSeverity(confidence string) report.Severity {
	switch confidence {
	case "High":
		return report.SevCritical
	case "Medium":
		return report.SevHigh
	default:
		return report.SevMedium
	}
}

func mapBrakemanConfidence(confidence string) report.Confidence {
	if confidence == "High" {
		return report.ConfidenceConfirmed
	}
	return report.ConfidenceNeedsReview
}

func mapBrakemanCategory(warningType string) string {
	lower := strings.ToLower(warningType)
	switch {
	case strings.Contains(lower, "command"):
		return "command-injection"
	case strings.Contains(lower, "sql"), strings.Contains(lower, "injection"):
		return "sql-injection"
	case strings.Contains(lower, "xss"), strings.Contains(lower, "cross"):
		return "xss"
	case strings.Contains(lower, "redirect"):
		return "open-redirect"
	case strings.Contains(lower, "deserial"), strings.Contains(lower, "yaml"):
		return "insecure-deserialization"
	case strings.Contains(lower, "mass"):
		return "mass-assignment"
	case strings.Contains(lower, "auth"), strings.Contains(lower, "session"):
		return "authentication"
	default:
		return "security"
	}
}

// ── Semgrep Ruby ──

// RunSemgrepRuby runs semgrep with Ruby rules on non-Rails Ruby projects.
func RunSemgrepRuby(target string) ([]report.Finding, error) {
	if !toolAvailable("semgrep") {
		return nil, nil
	}

	findings, err := runSemgrep("scan",
		"--config", "p/ruby",
		"--json",
		"--quiet",
		"--no-git-ignore",
		target,
	)
	if err != nil {
		return []report.Finding{}, err
	}
	for i := range findings {
		findings[i].Tool = "semgrep-ruby"
	}
	return findings, nil
}
