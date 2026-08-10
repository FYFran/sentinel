package runner

import (
	"encoding/json"
	"encoding/xml"
	"strings"
	"testing"

	"github.com/FYFran/sentinel/internal/report"
)

// ── ESLint Security ──

func TestParseESLintJSON_Empty(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
		wantN int
	}{
		{"empty array", []byte("[]"), 0},
		{"empty object array", []byte(`[{"filePath":"a.js","messages":[]}]`), 0},
		{"empty bytes", []byte{}, 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			findings, err := parseESLintJSON(tt.input)
			if err != nil && tt.name != "empty bytes" {
				t.Errorf("unexpected error: %v", err)
			}
			if len(findings) != tt.wantN {
				t.Errorf("expected %d findings, got %d", tt.wantN, len(findings))
			}
		})
	}
}

func TestParseESLintJSON_Valid(t *testing.T) {
	input := []byte(`[{
  "filePath": "src/app.js",
  "messages": [
    {"ruleId": "security/detect-child-process", "severity": 2, "message": "Unsafe child_process exec", "line": 15, "column": 5},
    {"ruleId": "security/detect-eval-with-expression", "severity": 1, "message": "eval with variable", "line": 42, "column": 10}
  ]
}]`)

	findings, err := parseESLintJSON(input)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(findings))
	}

	f0 := findings[0]
	if f0.Tool != "eslint-security" {
		t.Errorf("tool = %q", f0.Tool)
	}
	if f0.Severity != report.SevHigh {
		t.Errorf("severity = %q (severity:2 → HIGH)", f0.Severity)
	}
	if f0.FilePath != "src/app.js" {
		t.Errorf("filepath = %q", f0.FilePath)
	}

	f1 := findings[1]
	if f1.Severity != report.SevMedium {
		t.Errorf("severity = %q (severity:1 → MEDIUM)", f1.Severity)
	}
	if f1.Category != "code-injection" {
		t.Errorf("category = %q, want code-injection", f1.Category)
	}
}

func TestESLintCategoryMapping(t *testing.T) {
	tests := []struct {
		ruleID string
		want   string
	}{
		{"security/detect-child-process", "command-injection"},
		{"security/detect-eval-with-expression", "code-injection"},
		{"security/detect-object-injection", "code-injection"},
		{"security/detect-non-literal-fs-filename", "path-traversal"},
		{"security/detect-pseudoRandomBytes", "weak-crypto"},
		{"security/detect-possible-timing-attacks", "timing-attack"},
		{"security/detect-no-csrf-before-method-override", "csrf"},
		{"security/unknown-rule", "security"},
	}
	for _, tt := range tests {
		t.Run(tt.ruleID, func(t *testing.T) {
			got := mapESLintCategory(tt.ruleID)
			if got != tt.want {
				t.Errorf("mapESLintCategory(%q) = %q, want %q", tt.ruleID, got, tt.want)
			}
		})
	}
}

// ── Cargo Audit ──

func TestCargoAuditJSONParsing(t *testing.T) {
	input := []byte(`{
  "vulnerabilities": {
    "list": [
      {
        "advisory": {
          "id": "RUSTSEC-2024-0336",
          "package": "tokio",
          "title": "Data race in broadcast channel",
          "description": "The broadcast channel may drop messages",
          "url": "https://rustsec.org/advisories/RUSTSEC-2024-0336",
          "cvss": "7.5"
        },
        "package": {"name": "tokio", "version": "1.28.0"}
      }
    ]
  }
}`)

	var output CargoAuditOutput
	if err := json.Unmarshal(input, &output); err != nil {
		t.Fatalf("cargo-audit JSON unmarshal failed: %v", err)
	}
	if len(output.Vulnerabilities.List) != 1 {
		t.Fatalf("expected 1 vuln, got %d", len(output.Vulnerabilities.List))
	}

	v := output.Vulnerabilities.List[0]
	if v.Advisory.ID != "RUSTSEC-2024-0336" {
		t.Errorf("advisory id = %q", v.Advisory.ID)
	}
	if v.Package.Name != "tokio" {
		t.Errorf("package = %q", v.Package.Name)
	}
}

func TestRustSecSeverityMapping(t *testing.T) {
	tests := []struct {
		cvss string
		want report.Severity
	}{
		{"9.8", report.SevCritical},
		{"10.0", report.SevCritical},
		{"7.5", report.SevHigh},
		{"5.5", report.SevMedium},
		{"3.2", report.SevLow},
		{"", report.SevMedium},
	}
	for _, tt := range tests {
		got := mapRustSecSeverity(tt.cvss)
		if got != tt.want {
			t.Errorf("mapRustSecSeverity(%q) = %q, want %q", tt.cvss, got, tt.want)
		}
	}
}

// ── Cppcheck ──

func TestParseCppcheckXML_Valid(t *testing.T) {
	input := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<results version="2">
  <errors>
    <error id="bufferAccessOutOfBounds" severity="error" msg="Buffer is accessed out of bounds" verbose="Array 'buf[10]' accessed at index 42, which is out of bounds." cwe="788">
      <location file="src/main.c" line="100"/>
    </error>
    <error id="nullPointer" severity="warning" msg="Possible null pointer dereference" verbose="Pointer 'p' is dereferenced but could be null." cwe="476">
      <location file="src/util.c" line="50"/>
    </error>
  </errors>
</results>`)

	findings, err := parseCppcheckXML(input)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d", len(findings))
	}

	f0 := findings[0]
	if f0.Tool != "cppcheck" {
		t.Errorf("tool = %q", f0.Tool)
	}
	if f0.Severity != report.SevHigh {
		t.Errorf("severity = %q (error → HIGH)", f0.Severity)
	}
	if f0.CWE != "788" {
		t.Errorf("cwe = %q", f0.CWE)
	}
	if f0.FilePath != "src/main.c" {
		t.Errorf("filepath = %q", f0.FilePath)
	}
	if f0.LineNumber != 100 {
		t.Errorf("line = %d", f0.LineNumber)
	}

	f1 := findings[1]
	if f1.Severity != report.SevMedium {
		t.Errorf("severity = %q (warning → MEDIUM)", f1.Severity)
	}
}

func TestParseCppcheckXML_Empty(t *testing.T) {
	input := []byte(`<?xml version="1.0"?><results version="2"><errors></errors></results>`)
	findings, err := parseCppcheckXML(input)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected 0 findings, got %d", len(findings))
	}
}

func TestParseCppcheckXML_StderrPrefix(t *testing.T) {
	// cppcheck may output warnings before XML
	input := []byte("Checking src/main.c...\n" +
		"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
		"<results version=\"2\"><errors><error id=\"test\" severity=\"warning\" msg=\"test\" verbose=\"\" cwe=\"123\">" +
		"<location file=\"f.c\" line=\"1\"/></error></errors></results>")

	findings, err := parseCppcheckXML(input)
	if err != nil {
		t.Fatalf("parse with stderr prefix failed: %v", err)
	}
	if len(findings) != 1 {
		t.Errorf("expected 1 finding after stderr prefix strip, got %d", len(findings))
	}
}

func TestCppcheckCategoryMapping(t *testing.T) {
	tests := []struct {
		id   string
		want string
	}{
		{"bufferAccessOutOfBounds", "memory-safety"},
		{"nullPointer", "memory-safety"},
		{"memleak", "memory-safety"},
		{"doubleFree", "memory-safety"},
		{"uninitvar", "memory-safety"},
		{"invalidPrintfArgType_uint", "format-string"},
		{"command-injection", "command-injection"},
		{"unknownCheck", "security"},
	}
	for _, tt := range tests {
		got := mapCppcheckCategory(tt.id)
		if got != tt.want {
			t.Errorf("mapCppcheckCategory(%q) = %q, want %q", tt.id, got, tt.want)
		}
	}
}

func TestCppcheckSeverityMapping(t *testing.T) {
	tests := []struct {
		sev  string
		want report.Severity
	}{
		{"error", report.SevHigh},
		{"warning", report.SevMedium},
		{"style", report.SevLow},
		{"performance", report.SevLow},
		{"portability", report.SevLow},
	}
	for _, tt := range tests {
		got := mapCppcheckSeverity(tt.sev)
		if got != tt.want {
			t.Errorf("mapCppcheckSeverity(%q) = %q, want %q", tt.sev, got, tt.want)
		}
	}
}

// ── Brakeman ──

func TestParseBrakemanJSON_Valid(t *testing.T) {
	input := []byte(`{
  "warnings": [
    {
      "warning_type": "SQL Injection",
      "warning_code": 0,
      "fingerprint": "abc123",
      "check_name": "SQL",
      "message": "Possible SQL injection",
      "file": "app/controllers/users_controller.rb",
      "line": 15,
      "confidence": "High"
    }
  ]
}`)

	findings, err := parseBrakemanJSON(input)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}

	f := findings[0]
	if f.Tool != "brakeman" {
		t.Errorf("tool = %q", f.Tool)
	}
	if f.Category != "sql-injection" {
		t.Errorf("category = %q, want sql-injection", f.Category)
	}
	if f.Severity != report.SevCritical {
		t.Errorf("severity = %q (High confidence → CRITICAL)", f.Severity)
	}
	if f.FilePath != "app/controllers/users_controller.rb" {
		t.Errorf("filepath = %q", f.FilePath)
	}
	if f.Confidence != report.ConfidenceConfirmed {
		t.Errorf("confidence = %q", f.Confidence)
	}
}

func TestParseBrakemanJSON_Empty(t *testing.T) {
	input := []byte(`{"warnings":[]}`)
	findings, err := parseBrakemanJSON(input)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Errorf("expected 0 findings, got %d", len(findings))
	}
}

func TestBrakemanCategoryMapping(t *testing.T) {
	tests := []struct {
		warningType string
		want        string
	}{
		{"SQL Injection", "sql-injection"},
		{"Cross-Site Scripting", "xss"},
		{"Command Injection", "command-injection"},
		{"Redirect", "open-redirect"},
		{"Unsafe Deserialization", "insecure-deserialization"},
		{"Mass Assignment", "mass-assignment"},
		{"Authentication", "authentication"},
		{"Unknown Thing", "security"},
	}
	for _, tt := range tests {
		got := mapBrakemanCategory(tt.warningType)
		if got != tt.want {
			t.Errorf("mapBrakemanCategory(%q) = %q, want %q", tt.warningType, got, tt.want)
		}
	}
}

// ── Composer Audit ──

func TestParseComposerAuditJSON_Valid(t *testing.T) {
	input := []byte(`{
  "advisories": {
    "guzzlehttp/guzzle": [
      {
        "advisoryId": "GHSA-xxxx-xxxx-xxxx",
        "packageName": "guzzlehttp/guzzle",
        "title": "HTTP proxy header injection",
        "cve": "CVE-2023-12345",
        "link": "https://github.com/advisories/GHSA-xxxx-xxxx-xxxx"
      }
    ]
  }
}`)

	findings, err := parseComposerAuditJSON(input)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}

	f := findings[0]
	if f.Tool != "composer-audit" {
		t.Errorf("tool = %q", f.Tool)
	}
	if f.Category != "vulnerable-dependency" {
		t.Errorf("category = %q", f.Category)
	}
	if f.CWE != "CVE-2023-12345" {
		t.Errorf("cve/cwe = %q", f.CWE)
	}
	if f.FilePath != "composer.lock" {
		t.Errorf("filepath = %q", f.FilePath)
	}
}

func TestParseComposerAuditJSON_Empty(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
	}{
		{"empty string", []byte("")},
		{"null", []byte("null")},
		{"empty array", []byte("[]")},
		{"empty advisories", []byte(`{"advisories":{}}`)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			findings, err := parseComposerAuditJSON(tt.input)
			if err != nil {
				t.Errorf("unexpected error: %v", err)
			}
			if len(findings) != 0 {
				t.Errorf("expected 0 findings, got %d", len(findings))
			}
		})
	}
}

// ── JSON/Parsing resilience ──

func TestParseResilience_AllParsers(t *testing.T) {
	// Every parser must survive random garbage without panic
	inputs := [][]byte{
		nil,
		{},
		[]byte(""),
		[]byte("null"),
		[]byte("Not JSON at all"),
		[]byte("{"),
		[]byte{0x00, 0x00, 0x00},
		[]byte{0xEF, 0xBB, 0xBF},
	}

	for _, raw := range inputs {
		// These must not panic
		_, _ = parseESLintJSON(raw)
		_, _ = parseBrakemanJSON(raw)
		_, _ = parseComposerAuditJSON(raw)
		_, _ = parseCppcheckXML(raw)
	}
	t.Log("all parsers survived garbage input without panic")
}

// Verify xml import is not flagged as unused by compiler
var _ = xml.Unmarshal
var _ = strings.TrimSpace
var _ = json.Unmarshal
