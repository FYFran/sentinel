package runner

import (
	"testing"

	"github.com/FYFran/sentinel/internal/report"
)

func TestParseGitleaksOutput_Empty(t *testing.T) {
	tests := []struct {
		name    string
		input   []byte
		wantErr bool
		wantN   int
	}{
		{name: "nil bytes", input: nil, wantErr: false, wantN: 0},
		{name: "empty string", input: []byte(""), wantErr: false, wantN: 0},
		{name: "null literal", input: []byte("null"), wantErr: false, wantN: 0},
		{name: "empty array", input: []byte("[]"), wantErr: false, wantN: 0},
		{name: "whitespace", input: []byte("  \n  "), wantErr: false, wantN: 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			findings, err := parseGitleaksOutput(tt.input)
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

func TestParseGitleaksOutput_Valid(t *testing.T) {
	input := []byte(`[
  {
    "Description": "AWS Access Key",
    "StartLine": 15,
    "Match": "AKIAIOSFODNN7EXAMPLE",
    "Secret": "AKIAIOSFODNN7EXAMPLE",
    "File": "config/secrets.js",
    "Entropy": 4.2,
    "Tags": ["key", "aws"],
    "RuleID": "aws-access-key",
    "Fingerprint": "abc123def456"
  }
]`)

	findings, err := parseGitleaksOutput(input)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(findings))
	}

	f := findings[0]
	if f.FilePath != "config/secrets.js" {
		t.Errorf("filepath = %q", f.FilePath)
	}
	if f.LineNumber != 15 {
		t.Errorf("line = %d, want 15", f.LineNumber)
	}
	if f.Category != "secret-detected" {
		t.Errorf("category = %q, want %q", f.Category, "secret-detected")
	}
	if f.CWE != "CWE-798" {
		t.Errorf("cwe = %q, want CWE-798", f.CWE)
	}
	if f.Tool != "gitleaks" {
		t.Errorf("tool = %q, want gitleaks", f.Tool)
	}
}

func TestParseGitleaksOutput_Malformed(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
	}{
		{name: "plain text", input: []byte("not json")},
		{name: "object not array", input: []byte(`{"Description":"x"}`)},
		{name: "incomplete", input: []byte(`[{"Description":"x"`)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseGitleaksOutput(tt.input)
			if err == nil {
				t.Error("expected parse error, got nil")
			}
		})
	}
}

func TestParseGitleaksOutput_SecretMasking(t *testing.T) {
	input := []byte(`[{
    "Description": "Stripe Key",
    "StartLine": 3,
    "Match": "sk_live_abc123xyz789secret",
    "Secret": "sk_live_abc123xyz789secret",
    "File": ".env",
    "Entropy": 5.5,
    "Tags": ["api", "key"],
    "RuleID": "stripe-api-key",
    "Fingerprint": "f1"
  }]`)

	findings, err := parseGitleaksOutput(input)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}

	f := findings[0]
	if f.CodeSnippet == "sk_live_abc123xyz789secret" {
		t.Error("secret should be masked in CodeSnippet")
	}
	// Code field is also masked (uses same maskSecret function)
	if f.Code == "sk_live_abc123xyz789secret" {
		t.Error("secret should be masked in Code")
	}
	// Masked value should contain asterisks
	t.Logf("masked secret: %s", f.CodeSnippet)
}

func TestClassifyGitleaksSeverity(t *testing.T) {
	tests := []struct {
		name     string
		finding  GitleaksFinding
		wantSev  report.Severity
	}{
		{
			name:    "critical key tag",
			finding: GitleaksFinding{Tags: []string{"key"}, Entropy: 2.0},
			wantSev: report.SevCritical,
		},
		{
			name:    "credentials tag",
			finding: GitleaksFinding{Tags: []string{"credentials"}, Entropy: 2.0},
			wantSev: report.SevCritical,
		},
		{
			name:    "api token",
			finding: GitleaksFinding{Tags: []string{"token"}, Entropy: 2.0},
			wantSev: report.SevHigh,
		},
		{
			name:    "high entropy only",
			finding: GitleaksFinding{Tags: []string{}, Entropy: 5.5},
			wantSev: report.SevHigh,
		},
		{
			name:    "low entropy no tags",
			finding: GitleaksFinding{Tags: []string{}, Entropy: 3.0},
			wantSev: report.SevMedium,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifyGitleaksSeverity(tt.finding)
			if got != tt.wantSev {
				t.Errorf("severity = %q, want %q", got, tt.wantSev)
			}
		})
	}
}
