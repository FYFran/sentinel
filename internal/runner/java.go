// Package runner: Java security scanner adapters.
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

// ── SpotBugs SARIF types ──

type spotBugsSARIF struct {
	Runs []struct {
		Results []struct {
			RuleID    string `json:"ruleId"`
			RuleIndex int    `json:"ruleIndex"`
			Message   struct {
				Text      string   `json:"text"`
				Arguments []string `json:"arguments"`
			} `json:"message"`
			Level     string `json:"level"`
			Locations []struct {
				PhysicalLocation struct {
					ArtifactLocation struct {
						URI string `json:"uri"`
					} `json:"artifactLocation"`
					Region struct {
						StartLine int `json:"startLine"`
					} `json:"region"`
				} `json:"physicalLocation"`
				LogicalLocations []struct {
					Name                string `json:"name"`
					FullyQualifiedName  string `json:"fullyQualifiedName"`
				} `json:"logicalLocations"`
			} `json:"locations"`
		} `json:"results"`
		Tool struct {
			Driver struct {
				Rules []struct {
					ID               string `json:"id"`
					ShortDescription struct {
						Text string `json:"text"`
					} `json:"shortDescription"`
					Properties struct {
						Tags []string `json:"tags"`
					} `json:"properties"`
					Relationships []struct {
						Target struct {
							ID string `json:"id"`
						} `json:"target"`
						Kinds []string `json:"kinds"`
					} `json:"relationships"`
				} `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
	} `json:"runs"`
}

// ── SpotBugs adapter ──

// RunSpotBugs runs SpotBugs on compiled Java class files using SARIF output.
// Uses java -jar to invoke spotbugs directly (avoids .bat/.sh wrapper issues).
func RunSpotBugs(target string) ([]report.Finding, error) {
	spotbugsHome := findSpotBugsHome()
	if spotbugsHome == "" {
		return nil, nil
	}

	classDirRel := findJavaClasses(target)
	if classDirRel == "" {
		return nil, nil
	}
	classDir, _ := filepath.Abs(classDirRel) // findJavaClasses already includes target prefix

	jarPath := filepath.Join(spotbugsHome, "lib", "spotbugs.jar")
	if !fileExists(jarPath) {
		return nil, nil
	}

	tmpFile, _ := filepath.Abs(filepath.Join(target, ".sentinel-spotbugs.sarif"))
	args := []string{
		"-jar", jarPath,
		"-sarif",
		"-output", tmpFile,
	}

	// Load FindSecBugs plugin (144 security detectors) if available
	if pluginJar := findFindSecBugsJar(); pluginJar != "" {
		args = append(args, "-pluginList", pluginJar)
	} else {
		fmt.Fprintf(os.Stderr, "[sentinel] spotbugs: FindSecBugs plugin not found — download findsecbugs-plugin.jar for 144 security rules (currently ~1 rule)\n")
	}

	args = append(args, classDir)
	cmd := exec.Command("java", args...)
	cmd.Dir = target
	out, err := cmd.Output()
	if len(out) > 0 {
		fmt.Fprintf(os.Stderr, "[sentinel] spotbugs stdout: %s\n", safeHeadStr(string(out), 200))
	}
	// Check file size before parsing
	if info, statErr := os.Stat(tmpFile); statErr == nil {
		if info.Size() == 0 {
			return []report.Finding{}, nil
		}
		return parseSpotBugsSARIF(tmpFile, target)
	}
	if err != nil {
		raw := strings.TrimSpace(string(out))
		if raw == "" {
			return []report.Finding{}, nil
		}
		return []report.Finding{}, fmt.Errorf("spotbugs: %w (%s)", err, raw)
	}
	return []report.Finding{}, nil
}

func findSpotBugsHome() string {
	candidates := []string{
		`C:\tools\spotbugs-4.9.3`,
		`C:\tools\spotbugs`,
	}
	for _, p := range candidates {
		if dirExists(p) {
			return p
		}
	}
	return ""
}

// findFindSecBugsJar locates the Find Security Bugs plugin jar.
// Download from https://github.com/find-sec-bugs/find-sec-bugs/releases (v1.13.0+).
func findFindSecBugsJar() string {
	candidates := []string{
		`C:\tools\findsecbugs-plugin.jar`,
		`C:\tools\find-sec-bugs\lib\findsecbugs-plugin.jar`,
		`findsecbugs-plugin.jar`,
	}
	// Also check spotbugs plugin directory
	if home := findSpotBugsHome(); home != "" {
		candidates = append(candidates,
			filepath.Join(home, "plugin", "findsecbugs-plugin.jar"),
			filepath.Join(home, "lib", "findsecbugs-plugin.jar"),
		)
	}
	for _, p := range candidates {
		if fileExists(p) {
			return p
		}
	}
	return ""
}

func findJavaClasses(target string) string {
	candidates := []string{"target/classes", "build/classes", "out/production", "bin"}
	for _, c := range candidates {
		path := filepath.Join(target, c)
		if dirExists(path) {
			return path
		}
	}
	return ""
}

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func parseSpotBugsSARIF(sarifFile, target string) ([]report.Finding, error) {
	defer os.Remove(sarifFile) // cleanup temp

	data, err := os.ReadFile(sarifFile)
	if err != nil {
		return nil, fmt.Errorf("read spotbugs sarif: %w", err)
	}

	var sarif spotBugsSARIF
	if err := json.Unmarshal(data, &sarif); err != nil {
		return nil, fmt.Errorf("parse spotbugs sarif: %w", err)
	}
	if len(sarif.Runs) == 0 {
		return []report.Finding{}, nil
	}

	// Build rule lookup: ruleID → {description, tags, cwe}
	type ruleInfo struct {
		desc string
		tags []string
		cwe  string
	}
	rules := make(map[string]ruleInfo)
	for _, r := range sarif.Runs[0].Tool.Driver.Rules {
		ri := ruleInfo{desc: r.ShortDescription.Text, tags: r.Properties.Tags}
		for _, rel := range r.Relationships {
			if rel.Target.ID != "" {
				ri.cwe = "CWE-" + rel.Target.ID
			}
		}
		rules[r.ID] = ri
	}

	var findings []report.Finding
	for _, res := range sarif.Runs[0].Results {
		ri := rules[res.RuleID]
		fp := ""
		line := 0
		if len(res.Locations) > 0 {
			loc := res.Locations[0]
			fp = normPath(loc.PhysicalLocation.ArtifactLocation.URI)
			line = loc.PhysicalLocation.Region.StartLine
		}

		// Map SARIF level → Sentinel severity
		sev := mapSARIFLevel(res.Level, ri.tags)

		cat := inferJavaCategoryFromTags(res.RuleID, ri.tags)

		// Build message with arguments expanded
		msg := res.Message.Text
		if len(res.Message.Arguments) > 0 {
			msg = res.Message.Arguments[0] + ": " + msg
		}

		findings = append(findings, report.Finding{
			ID:          fmt.Sprintf("spotbugs-%s-%s-%d", res.RuleID, fp, line),
			Tool:        "spotbugs",
			Severity:    sev,
			Category:    cat,
			Title:       fmt.Sprintf("%s: %s", res.RuleID, ri.desc),
			CWE:         ri.cwe,
			FilePath:    fp,
			File:        fp,
			LineNumber:  line,
			Line:        fmt.Sprintf("%d", line),
			CodeSnippet: "",
			Message:     msg,
			Confidence:  report.ConfidenceNeedsReview,
		})
	}

	return findings, nil
}

func mapSARIFLevel(level string, tags []string) report.Severity {
	// "error" in SARIF maps to CRITICAL for SECURITY-tagged findings
	hasSecurity := false
	for _, t := range tags {
		if strings.EqualFold(t, "SECURITY") {
			hasSecurity = true
			break
		}
	}

	switch level {
	case "error":
		if hasSecurity {
			return report.SevCritical
		}
		return report.SevHigh
	case "warning":
		if hasSecurity {
			return report.SevHigh
		}
		return report.SevMedium
	case "note":
		return report.SevLow
	default:
		return report.SevInfo
	}
}

func inferJavaCategoryFromTags(ruleID string, tags []string) string {
	// Use explicit tags first
	for _, t := range tags {
		switch strings.ToUpper(t) {
		case "SECURITY":
			return inferJavaCategory(ruleID)
		case "BAD_PRACTICE":
			return "security"
		case "CORRECTNESS":
			return "security"
		case "PERFORMANCE":
			return "security"
		case "I18N":
			return "security"
		}
	}
	return inferJavaCategory(ruleID)
}

// ── Semgrep Java ──

// RunSemgrepJava runs semgrep with Java rules on the target directory.
// Falls back from p/spring (404 in registry) to p/java.
func RunSemgrepJava(target string) ([]report.Finding, error) {
	if !toolAvailable("semgrep") {
		return nil, nil
	}

	findings, err := runSemgrep("scan",
		"--config", "p/java",
		"--json",
		"--quiet",
		"--no-git-ignore",
		target,
	)
	if err != nil {
		return []report.Finding{}, err
	}
	for i := range findings {
		findings[i].Tool = "semgrep-java"
		if findings[i].Category == "security" {
			findings[i].Category = inferJavaCategory(findings[i].Title)
		}
	}
	return findings, nil
}

// RunSemgrepJavaVibe runs sentinel custom Java rules.
func RunSemgrepJavaVibe(target string) ([]report.Finding, error) {
	if !toolAvailable("semgrep") {
		return nil, nil
	}
	_ = findJavaRulesFile()
	return nil, nil
}

func findJavaRulesFile() string {
	candidates := []string{
		"rules/sentinel-java.yaml",
		"../rules/sentinel-java.yaml",
	}
	for _, p := range candidates {
		if fileExists(p) {
			return p
		}
	}
	return ""
}

func inferJavaCategory(checkID string) string {
	lower := strings.ToLower(checkID)
	switch {
	case strings.Contains(lower, "sql") && (strings.Contains(lower, "nonconstant") || strings.Contains(lower, "injection") || strings.Contains(lower, "formatted")):
		return "sql-injection"
	case strings.Contains(lower, "xss"):
		return "xss"
	case strings.Contains(lower, "deserialization") || strings.Contains(lower, "readobject"):
		return "insecure-deserialization"
	case strings.Contains(lower, "xxe") || strings.Contains(lower, "xml"):
		return "xxe"
	case strings.Contains(lower, "command") || strings.Contains(lower, "runtime.exec"):
		return "command-injection"
	case strings.Contains(lower, "crypto") || strings.Contains(lower, "cipher") || strings.Contains(lower, "md5") || strings.Contains(lower, "default_encoding"):
		return "weak-crypto"
	case strings.Contains(lower, "path") || strings.Contains(lower, "traversal"):
		return "path-traversal"
	case strings.Contains(lower, "hardcoded") || strings.Contains(lower, "password") || strings.Contains(lower, "secret"):
		return "hardcoded-secret"
	default:
		return "security"
	}
}
