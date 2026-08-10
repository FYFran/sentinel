// Package runner: C/C++ security scanner adapters.
//
// Dual-layer approach:
//   cppcheck — deep static analysis for memory bugs, undefined behavior, security flaws (~200 checks)
//   semgrep p/c — structural pattern matching for C-specific security rules
package runner

import (
	"encoding/xml"
	"fmt"
	"os/exec"
	"strconv"
	"strings"

	"github.com/FYFran/sentinel/internal/report"
)

// ── cppcheck ──

// CppcheckResults is the XML root for cppcheck v2.x output.
type CppcheckResults struct {
	XMLName xml.Name         `xml:"results"`
	Version string           `xml:"version,attr"`
	Errors  []CppcheckError  `xml:"errors>error"`
}

// CppcheckError is a single cppcheck finding.
type CppcheckError struct {
	ID       string `xml:"id,attr"`
	Severity string `xml:"severity,attr"`
	Msg      string `xml:"msg,attr"`
	Verbose  string `xml:"verbose,attr"`
	CWE      string `xml:"cwe,attr"`
	Location []struct {
		File string `xml:"file,attr"`
		Line string `xml:"line,attr"`
	} `xml:"location"`
}

// RunCppcheck runs cppcheck on a C/C++ project.
// Enables warning + security + portability checks, suppresses style noise.
func RunCppcheck(target string) ([]report.Finding, error) {
	if !toolAvailable("cppcheck") {
		return nil, nil
	}

	args := []string{
		"--xml",
		"--enable=warning,security,portability",
		"--suppress=missingIncludeSystem",
		"--quiet",
		target,
	}
	cmd := exec.Command("cppcheck", args...)
	out, err := cmd.Output()
	// cppcheck exits 1 when issues found — continue parsing
	if err != nil && len(out) == 0 {
		return []report.Finding{}, fmt.Errorf("cppcheck: %w", err)
	}
	if len(out) == 0 {
		return []report.Finding{}, nil
	}

	return parseCppcheckXML(out)
}

func parseCppcheckXML(raw []byte) ([]report.Finding, error) {
	raw = stripBOM(raw)

	// cppcheck may output non-XML stderr prefix before the XML body — strip it
	xmlStart := strings.Index(string(raw), "<?xml")
	if xmlStart > 0 {
		raw = raw[xmlStart:]
	}
	if xmlStart < 0 {
		// No XML found — cppcheck might have only errors
		return []report.Finding{}, nil
	}

	var results CppcheckResults
	if err := xml.Unmarshal(raw, &results); err != nil {
		return []report.Finding{}, fmt.Errorf("cppcheck xml parse: %w", err)
	}

	var findings []report.Finding
	for _, e := range results.Errors {
		file := ""
		line := 0
		if len(e.Location) > 0 {
			file = normPath(e.Location[0].File)
			line, _ = strconv.Atoi(e.Location[0].Line)
		}

		findings = append(findings, report.Finding{
			ID:          fmt.Sprintf("cppcheck-%s-%s-%d", e.ID, file, line),
			Tool:        "cppcheck",
			Severity:    mapCppcheckSeverity(e.Severity),
			Category:    mapCppcheckCategory(e.ID),
			Title:       fmt.Sprintf("%s: %s", e.ID, e.Msg),
			CWE:         e.CWE,
			FilePath:    file,
			File:        file,
			LineNumber:  line,
			Line:        fmt.Sprintf("%d", line),
			CodeSnippet: "",
			Message:     e.Verbose,
			Confidence:  report.ConfidenceNeedsReview,
		})
	}
	return findings, nil
}

func mapCppcheckSeverity(s string) report.Severity {
	switch strings.ToLower(s) {
	case "error":
		return report.SevHigh
	case "warning":
		return report.SevMedium
	case "style":
		return report.SevLow
	case "performance":
		return report.SevLow
	case "portability":
		return report.SevLow
	default:
		return report.SevInfo
	}
}

func mapCppcheckCategory(id string) string {
	lower := strings.ToLower(id)
	switch {
	case strings.Contains(lower, "overflow"), strings.Contains(lower, "buffer"),
		strings.Contains(lower, "memory"), strings.Contains(lower, "nullpointer"),
		strings.Contains(lower, "leak"), strings.Contains(lower, "doublefree"),
		strings.Contains(lower, "uninit"), strings.Contains(lower, "dangling"):
		return "memory-safety"
	case strings.Contains(lower, "format"), strings.Contains(lower, "printf"):
		return "format-string"
	case strings.Contains(lower, "injection"), strings.Contains(lower, "command"),
		strings.Contains(lower, "shell"):
		return "command-injection"
	default:
		return "security"
	}
}

// ── Semgrep C ──

// RunSemgrepC runs semgrep with C/C++ rules on the target directory.
func RunSemgrepC(target string) ([]report.Finding, error) {
	if !toolAvailable("semgrep") {
		return nil, nil
	}

	// semgrep supports C and C++ as GA languages
	findings, err := runSemgrep("scan",
		"--config", "p/c",
		"--json",
		"--quiet",
		"--no-git-ignore",
		target,
	)
	if err != nil {
		return []report.Finding{}, err
	}
	for i := range findings {
		findings[i].Tool = "semgrep-c"
	}
	return findings, nil
}
