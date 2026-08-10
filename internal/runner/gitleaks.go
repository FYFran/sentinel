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

// GitleaksFinding matches gitleaks JSON output structure.
type GitleaksFinding struct {
	Description string   `json:"Description"`
	StartLine   int      `json:"StartLine"`
	Match       string   `json:"Match"`
	Secret      string   `json:"Secret"`
	File        string   `json:"File"`
	Entropy     float64  `json:"Entropy"`
	Tags        []string `json:"Tags"`
	RuleID      string   `json:"RuleID"`
	Fingerprint string   `json:"Fingerprint"`
}

// RunGitleaks runs gitleaks detect on the target directory.
// Returns empty slice when tool runs successfully with 0 findings.
// Returns nil only when tool is not installed.
// Falls back to skipping gitleaks for non-git repos without .gitleaks.toml.
func RunGitleaks(target string) ([]report.Finding, error) {
	if !toolAvailable("gitleaks") {
		return nil, nil
	}

	// For non-git repos without explicit config, skip gitleaks gracefully
	if !isGitRepo(target) && !isGitleaksConfigPresent(target) {
		fmt.Fprintf(os.Stderr, "[sentinel] gitleaks: skipped — not a git repo (use .gitleaks.toml to enable)\n")
		return []report.Finding{}, nil
	}

	return runGitleaksDetect(target, true)
}

// RunGitleaksForce runs gitleaks without the git-repo guard — used by MCP sentinel_scan_secrets.
// Also skips project config to avoid filtering out findings the user explicitly wants to see.
func RunGitleaksForce(target string) ([]report.Finding, error) {
	if !toolAvailable("gitleaks") {
		return nil, nil
	}
	return runGitleaksDetect(target, false)
}

func runGitleaksDetect(target string, useConfig bool) ([]report.Finding, error) {
	args := []string{
		"detect",
		"--no-git",
		"--source", target,
		"-f", "json",
		"-r", "-",
		"--no-banner",
		"--log-level", "error",
		"--exit-code", "0",
	}

	if useConfig {
		configPath := findGitleaksConfig(target)
		if configPath != "" {
			args = append(args, "--config", configPath)
		}
	}

	// Baseline: if .gitleaks-baseline.json exists, use it to suppress known secrets
	baselinePath := filepath.Join(target, ".gitleaks-baseline.json")
	if _, err := os.Stat(baselinePath); err == nil {
		args = append(args, "--baseline-path", baselinePath)
	}

	cmd := exec.Command("gitleaks", args...)
	out, err := cmd.Output()
	// gitleaks exits 1 when leaks found — parse output regardless
	if err != nil {
		raw := strings.TrimSpace(string(out))
		if raw == "" {
			return []report.Finding{}, nil
		}
		if !strings.HasPrefix(raw, "[") && !strings.HasPrefix(raw, "{") {
			return []report.Finding{}, fmt.Errorf("gitleaks: %w", err)
		}
		return parseGitleaksOutput(out)
	}
	return parseGitleaksOutput(out)
}

func parseGitleaksOutput(raw []byte) ([]report.Finding, error) {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" || s == "[]" {
		return []report.Finding{}, nil // empty slice = 0 findings
	}

	var findings []GitleaksFinding
	if err := json.Unmarshal(raw, &findings); err != nil {
		return []report.Finding{}, fmt.Errorf("gitleaks parse: %w", err)
	}

	var result []report.Finding
	for _, f := range findings {
		sev := classifyGitleaksSeverity(f)
		fp := normPath(f.File)
		result = append(result, report.Finding{
			ID:          fmt.Sprintf("gitleaks-%s-%d", fp, f.StartLine),
			Tool:        "gitleaks",
			Severity:    sev,
			Category:    "secret-detected",
			Title:       fmt.Sprintf("%s: %s", f.RuleID, f.Description),
			FilePath:    fp,
			File:        fp,
			LineNumber:  f.StartLine,
			Line:        fmt.Sprintf("%d", f.StartLine),
			CodeSnippet: maskSecret(f.Secret),
			Code:        maskSecret(f.Secret),
			Message:     fmt.Sprintf("%s: %s", f.RuleID, f.Description),
			CWE:         "CWE-798",
			Confidence:  report.ConfidenceNeedsReview,
		})
	}
	return result, nil
}

// findGitleaksConfig looks for .gitleaks.toml in the target or project root.
func findGitleaksConfig(target string) string {
	candidates := []string{
		filepath.Join(target, ".gitleaks.toml"),
		".gitleaks.toml",
		"../.gitleaks.toml",
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func classifyGitleaksSeverity(f GitleaksFinding) report.Severity {
	for _, tag := range f.Tags {
		switch strings.ToLower(tag) {
		case "critical", "key", "credentials":
			return report.SevCritical
		case "api", "token":
			return report.SevHigh
		}
	}
	if f.Entropy > 5.0 {
		return report.SevHigh
	}
	return report.SevMedium
}

func maskSecret(s string) string {
	if len(s) <= 8 {
		return strings.Repeat("*", len(s))
	}
	return s[:4] + strings.Repeat("*", len(s)-8) + s[len(s)-4:]
}
