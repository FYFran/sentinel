package runner

import (
	"testing"

	"github.com/FYFran/sentinel/internal/report"
)

func TestParseSemgrepOutput_Empty(t *testing.T) {
	tests := []struct {
		name     string
		input    []byte
		wantErr  bool
		wantN    int // expected number of findings
	}{
		{
			name:    "empty bytes",
			input:   []byte{},
			wantErr: false,
			wantN:   0,
		},
		{
			name:    "empty string",
			input:   []byte(""),
			wantErr: false,
			wantN:   0,
		},
		{
			name:    "null literal",
			input:   []byte("null"),
			wantErr: false,
			wantN:   0,
		},
		{
			name:    "whitespace only",
			input:   []byte("   \n  \t  "),
			wantErr: false,
			wantN:   0,
		},
		{
			name:    "empty JSON object — no results key",
			input:   []byte(`{"results":[],"errors":[]}`),
			wantErr: false,
			wantN:   0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			findings, err := parseSemgrepOutput(tt.input)
			if tt.wantErr && err == nil {
				t.Errorf("expected error, got nil")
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

func TestParseSemgrepOutput_Valid(t *testing.T) {
	// Real semgrep --json output for a single SQL injection finding
	input := []byte(`{
  "results": [
    {
      "check_id": "python.lang.security.audit.formatted-string-sql.formatted-string-sql",
      "path": "src/app.py",
      "start": {"line": 42, "col": 5, "offset": 1024},
      "end": {"line": 42, "col": 30, "offset": 1049},
      "extra": {
        "message": "Detected formatted string passed to SQL query. This could lead to SQL injection.",
        "severity": "ERROR",
        "lines": "    query = f\"SELECT * FROM users WHERE id = {user_id}\"",
        "metadata": {
          "cwe": ["CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')"],
          "category": "security"
        }
      }
    }
  ],
  "errors": []
}`)

	findings, err := parseSemgrepOutput(input)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}

	f := findings[0]
	if f.FilePath != "src/app.py" {
		t.Errorf("filepath = %q, want %q", f.FilePath, "src/app.py")
	}
	if f.LineNumber != 42 {
		t.Errorf("line = %d, want 42", f.LineNumber)
	}
	if f.CWE != "CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')" {
		t.Errorf("cwe = %q", f.CWE)
	}
	if f.Category != "sql-injection" {
		t.Errorf("category = %q, want %q (inferCategory maps 'sql' → sql-injection)", f.Category, "sql-injection")
	}
	if f.Severity != report.SevCritical {
		t.Errorf("severity = %q, want %q (ERROR→CRITICAL)", f.Severity, report.SevCritical)
	}
}

func TestParseSemgrepOutput_BOM(t *testing.T) {
	// UTF-8 BOM (EF BB BF) + valid semgrep JSON
	bom := []byte{0xEF, 0xBB, 0xBF}
	json := []byte(`{"results":[{"check_id":"test.rule","path":"f.js","start":{"line":1,"col":1,"offset":0},"end":{"line":1,"col":1,"offset":0},"extra":{"message":"test","severity":"WARNING","lines":"x","metadata":{"category":"xss"}}}],"errors":[]}`)

	input := append(bom, json...)
	findings, err := parseSemgrepOutput(input)
	if err != nil {
		t.Fatalf("BOM parse failed: %v", err)
	}
	if len(findings) != 1 {
		t.Errorf("expected 1 finding after BOM strip, got %d", len(findings))
	}
}

func TestParseSemgrepOutput_Malformed(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
	}{
		{name: "plain text", input: []byte("this is not json")},
		{name: "incomplete JSON", input: []byte(`{"results": [`)},
		{name: "wrong type — array", input: []byte(`[1,2,3]`)},
		{name: "stderr warning before JSON", input: []byte(`WARNING: some tool warning
{"results":[],"errors":[]}`)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseSemgrepOutput(tt.input)
			if err == nil {
				t.Error("expected parse error, got nil")
			}
		})
	}
}

func TestParseSemgrepOutput_SeverityMapping(t *testing.T) {
	tests := []struct {
		severity string
		want     report.Severity
	}{
		{"ERROR", report.SevCritical},
		{"WARNING", report.SevHigh},
		{"INFO", report.SevInfo},
		{"UNKNOWN", report.SevLow},
		{"", report.SevLow},
	}
	for _, tt := range tests {
		got := mapSemgrepSeverity(tt.severity)
		if got != tt.want {
			t.Errorf("mapSemgrepSeverity(%q) = %q, want %q", tt.severity, got, tt.want)
		}
	}
}

func TestParseSemgrepOutput_CWEExtraction(t *testing.T) {
	tests := []struct {
		name string
		cwe  interface{}
		want string
	}{
		{"string cwe", "CWE-89", "CWE-89"},
		{"array cwe", []interface{}{"CWE-79"}, "CWE-79"},
		{"empty array", []interface{}{}, ""},
		{"nil", nil, ""},
		{"int cwe (unexpected type)", 89, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := extractCWE(tt.cwe)
			if got != tt.want {
				t.Errorf("extractCWE(%v) = %q, want %q", tt.cwe, got, tt.want)
			}
		})
	}
}

func TestParseSemgrepOutput_MultipleFindings(t *testing.T) {
	input := []byte(`{
  "results": [
    {
      "check_id": "xss.rule",
      "path": "a.js", "start":{"line":1,"col":1,"offset":0}, "end":{"line":1,"col":1,"offset":0},
      "extra": {"message":"XSS","severity":"ERROR","lines":"x","metadata":{"category":"xss"}}
    },
    {
      "check_id": "sqli.rule",
      "path": "b.js", "start":{"line":10,"col":1,"offset":100}, "end":{"line":10,"col":1,"offset":100},
      "extra": {"message":"SQLi","severity":"WARNING","lines":"y","metadata":{"category":"sql-injection"}}
    }
  ],
  "errors": []
}`)

	findings, err := parseSemgrepOutput(input)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(findings))
	}
	if findings[0].LineNumber != 1 {
		t.Errorf("first finding line = %d, want 1", findings[0].LineNumber)
	}
	if findings[1].LineNumber != 10 {
		t.Errorf("second finding line = %d, want 10", findings[1].LineNumber)
	}
}

func TestInferCategory(t *testing.T) {
	tests := []struct {
		checkID string
		want    string
	}{
		{"sql-injection-detector", "sql-injection"},
		{"detect-xss-vuln", "xss"},
		{"cors-misconfig-check", "cors-misconfig"},
		{"jwt-security-audit", "jwt-misconfig"},
		{"eval-injection-finder", "code-injection"},
		{"md5-weak-hash", "weak-crypto"},
		{"path-traversal-check", "path-traversal"},
		{"csrf-detection", "csrf"},
		{"ssrf-finder", "ssrf"},
		{"open-redirect-audit", "open-redirect"},
		{"unsafe-pickle-deserialization", "insecure-deserialization"},
		{"unknown-generic-rule", "security"},
	}
	for _, tt := range tests {
		t.Run(tt.checkID, func(t *testing.T) {
			got := inferCategory(tt.checkID)
			if got != tt.want {
				t.Errorf("inferCategory(%q) = %q, want %q", tt.checkID, got, tt.want)
			}
		})
	}
}
