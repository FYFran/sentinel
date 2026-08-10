package runner

import (
	"encoding/json"
	"testing"

	"github.com/FYFran/sentinel/internal/report"
)

func TestGosecJSONParsing(t *testing.T) {
	input := []byte(`{
  "Issues": [
    {
      "severity": "HIGH",
      "confidence": "HIGH",
      "cwe": {"id": "798", "url": "https://cwe.mitre.org/data/definitions/798.html"},
      "rule_id": "G101",
      "details": "Potential hardcoded credentials",
      "file": "F:\\project\\config\\db.go",
      "line": "25",
      "code": "password := \"supersecret123\""
    },
    {
      "severity": "MEDIUM",
      "confidence": "MEDIUM",
      "cwe": {"id": "327", "url": ""},
      "rule_id": "G401",
      "details": "Use of weak cryptographic primitive",
      "file": "F:\\project\\crypto\\hash.go",
      "line": "10",
      "code": "h := md5.New()"
    }
  ]
}`)

	var output gosecOutput
	if err := json.Unmarshal(input, &output); err != nil {
		t.Fatalf("gosec JSON unmarshal failed: %v", err)
	}
	if len(output.Issues) != 2 {
		t.Fatalf("expected 2 issues, got %d", len(output.Issues))
	}

	iss1 := output.Issues[0]
	if iss1.RuleID != "G101" {
		t.Errorf("rule_id = %q, want G101", iss1.RuleID)
	}
	if iss1.Severity != "HIGH" {
		t.Errorf("severity = %q, want HIGH", iss1.Severity)
	}
	if iss1.CWE.ID != "798" {
		t.Errorf("cwe.id = %q, want 798", iss1.CWE.ID)
	}

	iss2 := output.Issues[1]
	if iss2.RuleID != "G401" {
		t.Errorf("rule_id = %q, want G401", iss2.RuleID)
	}
}

func TestGosecSeverityMapping(t *testing.T) {
	tests := []struct {
		input string
		want  report.Severity
	}{
		{"HIGH", report.SevHigh},
		{"MEDIUM", report.SevMedium},
		{"LOW", report.SevLow},
		{"UNKNOWN", report.SevLow},
		{"", report.SevLow},
	}
	for _, tt := range tests {
		got := mapGosecSeverity(tt.input)
		if got != tt.want {
			t.Errorf("mapGosecSeverity(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestGosecCategoryMapping(t *testing.T) {
	tests := []struct {
		ruleID string
		want   string
	}{
		{"G101", "hardcoded-secret"},
		{"G106", "hardcoded-secret"},
		{"G102", "sql-injection"},
		{"G109", "sql-injection"},
		{"G103", "command-injection"},
		{"G201", "command-injection"},
		{"G202", "command-injection"},
		{"G203", "command-injection"},
		{"G204", "command-injection"},
		{"G301", "path-traversal"},
		{"G304", "path-traversal"},
		{"G306", "path-traversal"},
		{"G401", "weak-crypto"},
		{"G405", "weak-crypto"},
		{"G501", "weak-crypto"},
		{"G505", "weak-crypto"},
		{"G601", "security"},
		{"G999", "security"},
	}
	for _, tt := range tests {
		t.Run(tt.ruleID, func(t *testing.T) {
			got := mapGosecCategory(tt.ruleID)
			if got != tt.want {
				t.Errorf("mapGosecCategory(%q) = %q, want %q", tt.ruleID, got, tt.want)
			}
		})
	}
}

func TestGosecCWEExtraction(t *testing.T) {
	tests := []struct {
		name string
		iss  GosecIssue
		want string
	}{
		{
			name: "has cwe",
			iss: GosecIssue{CWE: struct {
				ID  string `json:"id"`
				URL string `json:"url"`
			}{ID: "798"}},
			want: "CWE-798",
		},
		{
			name: "empty cwe",
			iss:  GosecIssue{},
			want: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := mapGosecCWE(tt.iss)
			if got != tt.want {
				t.Errorf("mapGosecCWE() = %q, want %q", got, tt.want)
			}
		})
	}
}
