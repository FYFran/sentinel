package runner

import (
	"testing"

	"github.com/FYFran/sentinel/internal/report"
)

func TestParseBanditOutput_Empty(t *testing.T) {
	tests := []struct {
		name    string
		input   []byte
		wantErr bool
		wantN   int
	}{
		{name: "empty bytes", input: []byte{}, wantErr: false, wantN: 0},
		{name: "empty string", input: []byte(""), wantErr: false, wantN: 0},
		{name: "null literal", input: []byte("null"), wantErr: false, wantN: 0},
		{name: "whitespace only", input: []byte("  \n  "), wantErr: false, wantN: 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			findings, err := parseBanditOutput(tt.input)
			if tt.wantErr && err == nil {
				t.Error("expected error, got nil")
			}
			if !tt.wantErr && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
			if len(findings) != tt.wantN {
				t.Errorf("expected %d findings, got %d", tt.wantN, len(findings))
			}
		})
	}
}

func TestParseBanditOutput_Valid(t *testing.T) {
	input := []byte(`{
  "results": [
    {
      "filename": "app/views.py",
      "line_number": 15,
      "issue_text": "Possible SQL injection vector through string-based query construction.",
      "issue_severity": "MEDIUM",
      "issue_confidence": "HIGH",
      "test_id": "B608",
      "test_name": "hardcoded_sql_expressions",
      "code": "query = \"SELECT * FROM users WHERE id = \" + user_id\ncursor.execute(query)",
      "more_info": "https://bandit.readthedocs.io/en/latest/plugins/b608_hardcoded_sql_expressions.html",
      "cwe": {"id": 89, "link": "https://cwe.mitre.org/data/definitions/89.html"}
    }
  ],
  "metrics": {
    "_totals": {
      "CONFIDENCE.HIGH": 1,
      "SEVERITY.MEDIUM": 1,
      "LOC": 200
    }
  }
}`)

	findings, err := parseBanditOutput(input)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}

	f := findings[0]
	if f.FilePath != "app/views.py" {
		t.Errorf("filepath = %q", f.FilePath)
	}
	if f.LineNumber != 15 {
		t.Errorf("line = %d, want 15", f.LineNumber)
	}
	if f.CWE != "CWE-89" {
		t.Errorf("cwe = %q, want CWE-89", f.CWE)
	}
	if f.Severity != report.SevMedium {
		t.Errorf("severity = %q, want MEDIUM", f.Severity)
	}
	if f.Tool != "bandit" {
		t.Errorf("tool = %q, want bandit", f.Tool)
	}
}

func TestParseBanditOutput_BOM(t *testing.T) {
	bom := []byte{0xEF, 0xBB, 0xBF}
	json := []byte(`{"results":[{"filename":"t.py","line_number":1,"issue_text":"x","issue_severity":"LOW","issue_confidence":"LOW","test_id":"B101","test_name":"assert_used","code":"assert True","cwe":{"id":0,"link":""}}],"metrics":{"_totals":{}}}`)

	input := append(bom, json...)
	findings, err := parseBanditOutput(input)
	if err != nil {
		t.Fatalf("BOM parse failed: %v", err)
	}
	if len(findings) != 1 {
		t.Errorf("expected 1 finding after BOM strip, got %d", len(findings))
	}
}

func TestParseBanditOutput_Malformed(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
	}{
		{name: "plain text", input: []byte("not valid json")},
		{name: "incomplete", input: []byte(`{"results": [`)},
		{name: "stderr warning mix", input: []byte(`[extension_loader] WARNING - something
{"results":[],"metrics":{}}`)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseBanditOutput(tt.input)
			if err == nil {
				t.Error("expected parse error, got nil")
			}
		})
	}
}

func TestBanditSeverityMapping(t *testing.T) {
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
		got := mapBanditSeverity(tt.input)
		if got != tt.want {
			t.Errorf("mapBanditSeverity(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestBanditCategoryMapping(t *testing.T) {
	tests := []struct {
		testID string
		want   string
	}{
		{"B101", "command-injection"}, // B1xx → command-injection
		{"B201", "command-injection"}, // B2xx → command-injection
		{"B301", "weak-crypto"},       // B3xx → weak-crypto
		{"B401", "hardcoded-secret"},  // B4xx → hardcoded-secret
		{"B501", "hardcoded-secret"},  // B5xx → hardcoded-secret
		{"B601", "insecure-deserialization"},
		{"B701", "sql-injection"},
		{"B999", "security"}, // unknown → generic
	}
	for _, tt := range tests {
		t.Run(tt.testID, func(t *testing.T) {
			got := mapBanditCategory(tt.testID)
			if got != tt.want {
				t.Errorf("mapBanditCategory(%q) = %q, want %q", tt.testID, got, tt.want)
			}
		})
	}
}

func TestParseBanditOutput_NoCWE(t *testing.T) {
	input := []byte(`{
  "results": [{
    "filename": "x.py", "line_number": 1,
    "issue_text": "test", "issue_severity": "LOW", "issue_confidence": "LOW",
    "test_id": "B999", "test_name": "test", "code": "x",
    "cwe": {"id": 0, "link": ""}
  }],
  "metrics": {"_totals": {}}
}`)

	findings, err := parseBanditOutput(input)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if findings[0].CWE != "" {
		t.Errorf("CWE should be empty when id=0, got %q", findings[0].CWE)
	}
}
