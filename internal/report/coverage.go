// Package report: scan coverage reporting.
// Tells the user what scanners ran, how many rules were checked,
// and whether the scan was comprehensive.
package report

import (
	"fmt"
	"strings"
)

// CoverageInfo describes what scanners ran and what they covered.
type CoverageInfo struct {
	Language    string          `json:"language"`
	Scanners    []ScannerCover  `json:"scanners"`
	Skipped     []ScannerSkip   `json:"skipped,omitempty"`
	TotalRules  int             `json:"total_rules"`
}

// ScannerCover records a successfully-run scanner.
type ScannerCover struct {
	Name  string `json:"name"`
	Rules int    `json:"rules"`
}

// ScannerSkip records a scanner that was skipped and why.
type ScannerSkip struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// estimatedRuleCounts maps scanner names to approximate rule counts.
var estimatedRuleCounts = map[string]int{
	"gitleaks":              44,
	"semgrep-js":            200,
	"semgrep-vibe":          34,
	"semgrep-python":        31,
	"semgrep-python-vibe":   22,
	"semgrep-java":          80,
	"bandit":                72,
	"spotbugs":              150,
	"hallucination-npm":     1,
	"hallucination-pypi":    1,
}

// BuildCoverage builds a coverage report from scan results.
func BuildCoverage(lang string, runnerResults []RunnerResult) CoverageInfo {
	c := CoverageInfo{
		Language: lang,
	}

	for _, r := range runnerResults {
		if r.Skipped {
			c.Skipped = append(c.Skipped, ScannerSkip{
				Name:   r.Name,
				Reason: r.SkipReason,
			})
			continue
		}
		rules := estimatedRuleCounts[r.Name]
		if rules == 0 {
			rules = 1
		}
		c.Scanners = append(c.Scanners, ScannerCover{
			Name:  r.Name,
			Rules: rules,
		})
		c.TotalRules += rules
	}

	return c
}

// RunnerResult is a single scanner execution result (for coverage reporting).
type RunnerResult struct {
	Name       string
	Skipped    bool
	SkipReason string
	Findings   int
}

// Summary returns a human-readable coverage summary.
func (c *CoverageInfo) Summary() string {
	var b strings.Builder

	b.WriteString(fmt.Sprintf("  识别语言：%s\n", c.Language))
	b.WriteString(fmt.Sprintf("  已执行扫描器：%d 个\n", len(c.Scanners)))

	for _, s := range c.Scanners {
		b.WriteString(fmt.Sprintf("    ✅ %s（%d 条规则）\n", s.Name, s.Rules))
	}

	if len(c.Skipped) > 0 {
		b.WriteString(fmt.Sprintf("  跳过：%d 个扫描器\n", len(c.Skipped)))
		for _, s := range c.Skipped {
			b.WriteString(fmt.Sprintf("    ⚪ %s — %s\n", s.Name, s.Reason))
		}
	}

	b.WriteString(fmt.Sprintf("\n  共 %d 条安全规则已执行\n", c.TotalRules))

	// Warn if coverage is thin
	if c.TotalRules < 50 {
		b.WriteString("  ⚠️ 规则覆盖较少，建议安装更多扫描器（运行 sentinel init 查看）\n")
	}

	return b.String()
}

// IsComprehensive returns true if scan coverage is adequate.
func (c *CoverageInfo) IsComprehensive() bool {
	return c.TotalRules >= 50
}
