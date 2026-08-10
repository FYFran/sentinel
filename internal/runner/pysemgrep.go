package runner

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/FYFran/sentinel/internal/report"
)

// RunSemgrepPython runs semgrep with Python community rules on the target directory.
func RunSemgrepPython(target string) ([]report.Finding, error) {
	if !toolAvailable("semgrep") {
		return nil, nil
	}

	findings, err := runSemgrep("scan",
		"--config", "p/python",
		"--json",
		"--quiet",
		"--no-git-ignore",
		target,
	)
	if err != nil {
		return []report.Finding{}, err
	}
	for i := range findings {
		findings[i].Tool = "semgrep-python"
	}
	return findings, nil
}

// RunSemgrepPythonVibe runs semgrep with Sentinel custom Python rules.
func RunSemgrepPythonVibe(target string) ([]report.Finding, error) {
	if !toolAvailable("semgrep") {
		return nil, nil
	}

	rulesPath := findPythonRulesFile()
	if rulesPath == "" {
		return nil, nil
	}

	findings, err := runSemgrep("scan",
		"--config", rulesPath,
		"--json",
		"--quiet",
		"--no-git-ignore",
		target,
	)
	if err != nil {
		return []report.Finding{}, err
	}
	for i := range findings {
		findings[i].Tool = "semgrep-python"
	}
	return findings, nil
}

func findPythonRulesFile() string {
	candidates := []string{
		"rules/sentinel-python.yaml",
		"../rules/sentinel-python.yaml",
		"../../rules/sentinel-python.yaml",
	}
	for _, p := range candidates {
		if fileExists(p) {
			return p
		}
	}
	if exe, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(exe), "rules", "sentinel-python.yaml")
		if fileExists(p) {
			return p
		}
	}
	return ""
}

// inferPythonCategory maps semgrep check IDs to Sentinel categories for Python.
func inferPythonCategory(checkID string) string {
	lower := strings.ToLower(checkID)
	switch {
	case strings.Contains(lower, "sql") || strings.Contains(lower, "sqli"):
		return "sql-injection"
	case strings.Contains(lower, "xss") || strings.Contains(lower, "cross-site"):
		return "xss"
	case strings.Contains(lower, "pickle") || strings.Contains(lower, "deserial"):
		return "insecure-deserialization"
	case strings.Contains(lower, "yaml") && strings.Contains(lower, "load"):
		return "insecure-deserialization"
	case strings.Contains(lower, "eval") || strings.Contains(lower, "exec"):
		return "code-injection"
	case strings.Contains(lower, "subprocess") || strings.Contains(lower, "os.system"):
		return "command-injection"
	case strings.Contains(lower, "random") && !strings.Contains(lower, "secrets"):
		return "weak-crypto"
	case strings.Contains(lower, "md5") || strings.Contains(lower, "sha1") || strings.Contains(lower, "hashlib"):
		return "weak-crypto"
	case strings.Contains(lower, "password") || strings.Contains(lower, "secret") || strings.Contains(lower, "key"):
		return "hardcoded-secret"
	case strings.Contains(lower, "request") && (strings.Contains(lower, "verify") || strings.Contains(lower, "ssl")):
		return "ssl-verification"
	default:
		return "security"
	}
}
