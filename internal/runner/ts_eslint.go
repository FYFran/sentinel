// Package runner: TypeScript/JavaScript ESLint security plugin runner.
//
// eslint-plugin-security provides ~15 Node.js-specific security rules
// that complement semgrep's cross-file taint analysis with single-file heuristics.
// Runs only when eslint is already configured in the project.
package runner

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/FYFran/sentinel/internal/report"
)

// ESLintMessage is a single eslint JSON output message.
type ESLintMessage struct {
	RuleID    string `json:"ruleId"`
	Severity  int    `json:"severity"` // 1=warning, 2=error
	Message   string `json:"message"`
	Line      int    `json:"line"`
	Column    int    `json:"column"`
}

// ESLintOutput is the top-level eslint JSON structure.
type ESLintOutput []struct {
	FilePath string         `json:"filePath"`
	Messages []ESLintMessage `json:"messages"`
}

// RunESLintSecurity runs eslint with security-related plugins if configured.
// Gracefully skips if eslint is not configured in the project.
func RunESLintSecurity(target string) ([]report.Finding, error) {
	if !toolAvailable("npx") {
		return nil, nil
	}

	// Only run if the project has eslint configured
	configFound := hasESLintConfig(target)
	if !configFound {
		return []report.Finding{}, nil
	}

	// Check if eslint-plugin-security is available
	pkgPath := filepath.Join(target, "package.json")
	if _, err := os.Stat(pkgPath); os.IsNotExist(err) {
		return []report.Finding{}, nil
	}

	// Run eslint with security rules using npx
	args := []string{
		"eslint",
		"--rule", "security/detect-unsafe-regex:error",
		"--rule", "security/detect-buffer-noassert:error",
		"--rule", "security/detect-child-process:error",
		"--rule", "security/detect-disable-mustache-escape:error",
		"--rule", "security/detect-eval-with-expression:error",
		"--rule", "security/detect-no-csrf-before-method-override:error",
		"--rule", "security/detect-non-literal-require:error",
		"--rule", "security/detect-non-literal-fs-filename:error",
		"--rule", "security/detect-object-injection:error",
		"--rule", "security/detect-pseudoRandomBytes:error",
		"--rule", "security/detect-possible-timing-attacks:error",
		"--format", "json",
		"--no-error-on-unmatched-pattern",
		filepath.Join(target, "src"), filepath.Join(target, "lib"), target,
	}
	cmd := exec.Command("npx", args...)
	cmd.Dir = target
	out, err := cmd.Output()
	// eslint exits 1 when issues found
	if err != nil && len(out) == 0 {
		return []report.Finding{}, nil // eslint not configured or plugin not installed
	}
	if len(out) == 0 {
		return []report.Finding{}, nil
	}

	return parseESLintJSON(out)
}

func hasESLintConfig(target string) bool {
	configs := []string{
		".eslintrc.js", ".eslintrc.cjs", ".eslintrc.yaml", ".eslintrc.yml", ".eslintrc.json",
		"eslint.config.js", "eslint.config.mjs", "eslint.config.cjs",
	}
	for _, c := range configs {
		if _, err := os.Stat(filepath.Join(target, c)); err == nil {
			return true
		}
	}
	return false
}

func parseESLintJSON(raw []byte) ([]report.Finding, error) {
	raw = stripBOM(raw)

	var output ESLintOutput
	if err := json.Unmarshal(raw, &output); err != nil {
		return []report.Finding{}, fmt.Errorf("eslint parse: %w", err)
	}

	var findings []report.Finding
	securityRules := map[string]bool{
		"security/detect-unsafe-regex":                   true,
		"security/detect-buffer-noassert":                true,
		"security/detect-child-process":                  true,
		"security/detect-disable-mustache-escape":        true,
		"security/detect-eval-with-expression":           true,
		"security/detect-no-csrf-before-method-override": true,
		"security/detect-non-literal-require":            true,
		"security/detect-non-literal-fs-filename":        true,
		"security/detect-object-injection":               true,
		"security/detect-pseudoRandomBytes":              true,
		"security/detect-possible-timing-attacks":        true,
	}

	for _, file := range output {
		for _, msg := range file.Messages {
			if !securityRules[msg.RuleID] {
				continue
			}
			fp := normPath(file.FilePath)
			findings = append(findings, report.Finding{
				ID:          fmt.Sprintf("eslint-%s-%s-%d", msg.RuleID, fp, msg.Line),
				Tool:        "eslint-security",
				Severity:    mapESLintSeverity(msg.Severity),
				Category:    mapESLintCategory(msg.RuleID),
				Title:       fmt.Sprintf("%s: %s", msg.RuleID, msg.Message),
				FilePath:    fp,
				File:        fp,
				LineNumber:  msg.Line,
				Line:        fmt.Sprintf("%d", msg.Line),
				CodeSnippet: "",
				Message:     msg.Message,
				Confidence:  report.ConfidenceNeedsReview,
			})
		}
	}
	return findings, nil
}

func mapESLintSeverity(sev int) report.Severity {
	if sev >= 2 {
		return report.SevHigh
	}
	return report.SevMedium
}

func mapESLintCategory(ruleID string) string {
	switch ruleID {
	case "security/detect-child-process":
		return "command-injection"
	case "security/detect-eval-with-expression":
		return "code-injection"
	case "security/detect-non-literal-fs-filename":
		return "path-traversal"
	case "security/detect-object-injection":
		return "code-injection"
	case "security/detect-pseudoRandomBytes":
		return "weak-crypto"
	case "security/detect-possible-timing-attacks":
		return "timing-attack"
	case "security/detect-no-csrf-before-method-override":
		return "csrf"
	default:
		return "security"
	}
}
