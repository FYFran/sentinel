// Package score calculates the Sentinel security score (0-100).
// Uses per-severity deduction caps so multiple findings of the same type
// don't collapse the score — 2 CRITICAL findings are enough signal.
package score

import (
	"math"

	"github.com/FYFran/sentinel/internal/report"
)

// severityCaps limits total deduction per severity level.
// Beyond the cap, additional findings are still shown but don't reduce the score.
var severityCaps = map[report.Severity]float64{
	report.SevCritical: 50, // max 2 CRITICAL findings
	report.SevHigh:     30, // max 2 HIGH findings
	report.SevMedium:   15, // max ~2 MEDIUM findings
	report.SevLow:       5, // max ~2 LOW findings
	report.SevInfo:      0, // INFO never affects score
}

// severityDeduction returns the raw deduction for a given severity (before AI coefficient).
func severityDeduction(s report.Severity) float64 {
	switch s {
	case report.SevCritical:
		return 25.0
	case report.SevHigh:
		return 15.0
	case report.SevMedium:
		return 8.0
	case report.SevLow:
		return 3.0
	default:
		return 0 // INFO = no deduction
	}
}

// Calculate computes a 0-100 security score from findings.
// Caps per-severity deductions and applies AI verdict coefficients.
func Calculate(findings []report.Finding) int {
	if len(findings) == 0 {
		return 100
	}

	// Accumulate per-severity deductions
	perSev := make(map[report.Severity]float64)
	for _, f := range findings {
		raw := severityDeduction(f.Severity)
		// Apply AI verdict coefficient
		switch f.AIVerdict {
		case "FP":
			raw *= 0.1
		case "UNCERTAIN":
			raw *= 0.5
		}
		perSev[f.Severity] += raw
	}

	// Apply per-severity caps and compute total
	score := 100.0
	for sev, ded := range perSev {
		cap := severityCaps[sev]
		score -= math.Min(ded, cap)
	}

	if score < 0 {
		score = 0
	}
	return int(score)
}

// Grade returns a human-readable grade label and emoji for a score.
func Grade(score int) (label, emoji string) {
	switch {
	case score >= 80:
		return "可以上线", "🟢"
	case score >= 50:
		return "修复高危后重新扫描", "🟡"
	default:
		return "不建议上线，须重点修复", "🔴"
	}
}

// PassThreshold returns true if the score meets or exceeds the threshold.
func PassThreshold(score, threshold int) bool {
	return score >= threshold
}

// ThresholdLabel returns a verdict string for score vs threshold.
func ThresholdLabel(score, threshold int) string {
	if PassThreshold(score, threshold) {
		return "✅ 已达到上线标准"
	}
	return "还差 " + itoa(threshold-score) + " 分达到上线标准（" + itoa(threshold) + " 分）"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [12]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
