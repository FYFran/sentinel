package score

import (
	"testing"

	"github.com/FYFran/sentinel/internal/report"
)

func TestCalculate_Empty(t *testing.T) {
	s := Calculate(nil)
	if s != 100 {
		t.Errorf("empty findings = 100, got %d", s)
	}
}

func TestCalculate_AllClear(t *testing.T) {
	s := Calculate([]report.Finding{})
	if s != 100 {
		t.Errorf("no findings = 100, got %d", s)
	}
}

func TestCalculate_Critical(t *testing.T) {
	findings := []report.Finding{
		{Severity: report.SevCritical, AIVerdict: "TP", AIRawConfidence: 0.95},
	}
	s := Calculate(findings)
	if s != 75 { // 100 - 25 (under 50 cap)
		t.Errorf("1 CRITICAL TP = 75, got %d", s)
	}
}

func TestCalculate_CriticalCap(t *testing.T) {
	// 3 CRITICAL TP = 75 raw, capped at 50 → score = 50
	findings := []report.Finding{
		{Severity: report.SevCritical, AIVerdict: "TP", AIRawConfidence: 0.95},
		{Severity: report.SevCritical, AIVerdict: "TP", AIRawConfidence: 0.95},
		{Severity: report.SevCritical, AIVerdict: "TP", AIRawConfidence: 0.95},
	}
	s := Calculate(findings)
	if s != 50 { // 100 - 50 cap
		t.Errorf("3 CRITICAL TP capped = 50, got %d", s)
	}
}

func TestCalculate_HighFP(t *testing.T) {
	findings := []report.Finding{
		{Severity: report.SevHigh, AIVerdict: "FP", AIRawConfidence: 0.90},
	}
	s := Calculate(findings)
	// HIGH = -15, but FP * 0.1 = -1.5 → score = 98
	if s < 97 || s > 99 {
		t.Errorf("1 HIGH FP ≈ 98, got %d", s)
	}
}

func TestCalculate_InfoNoImpact(t *testing.T) {
	findings := []report.Finding{
		{Severity: report.SevInfo, AIVerdict: "TP", AIRawConfidence: 0.95},
		{Severity: report.SevInfo, AIVerdict: "TP", AIRawConfidence: 0.95},
		{Severity: report.SevInfo, AIVerdict: "TP", AIRawConfidence: 0.95},
	}
	s := Calculate(findings)
	if s != 100 { // INFO cap is 0
		t.Errorf("3 INFO = 100 (no score impact), got %d", s)
	}
}

func TestCalculate_MultipleMixed(t *testing.T) {
	findings := []report.Finding{
		{Severity: report.SevCritical, AIVerdict: "TP", AIRawConfidence: 0.95},  // -25
		{Severity: report.SevHigh, AIVerdict: "TP", AIRawConfidence: 0.95},       // -15
		{Severity: report.SevMedium, AIVerdict: "FP", AIRawConfidence: 0.80},     // -8*0.1 = -0.8
		{Severity: report.SevLow, AIVerdict: "UNCERTAIN", AIRawConfidence: 0.50}, // -3*0.5 = -1.5
	}
	s := Calculate(findings)
	// 100 - 25 - 15 - 0.8 - 1.5 = 57.7 → 57
	if s < 55 || s > 60 {
		t.Errorf("mixed findings ≈ 57, got %d", s)
	}
}

func TestGrade(t *testing.T) {
	tests := []struct {
		score int
		emoji string
	}{
		{100, "🟢"},
		{85, "🟢"},
		{80, "🟢"},
		{79, "🟡"},
		{55, "🟡"},
		{50, "🟡"},
		{49, "🔴"},
		{10, "🔴"},
		{0, "🔴"},
	}
	for _, tc := range tests {
		_, emoji := Grade(tc.score)
		if emoji != tc.emoji {
			t.Errorf("score %d: expected %s, got %s", tc.score, tc.emoji, emoji)
		}
	}
}

func TestPassThreshold(t *testing.T) {
	tests := []struct {
		score     int
		threshold int
		pass      bool
	}{
		{100, 80, true},
		{85, 80, true},
		{80, 80, true},
		{79, 80, false},
		{50, 60, false},
		{60, 60, true},
	}
	for _, tc := range tests {
		if PassThreshold(tc.score, tc.threshold) != tc.pass {
			t.Errorf("score %d threshold %d: expected %v", tc.score, tc.threshold, tc.pass)
		}
	}
}
