package runner

import (
	"testing"

	"github.com/FYFran/sentinel/internal/report"
)

func TestMapSARIFLevel(t *testing.T) {
	tests := []struct {
		name         string
		level        string
		tags         []string
		wantSeverity report.Severity
	}{
		{"error+security → CRITICAL", "error", []string{"SECURITY"}, report.SevCritical},
		{"error no security → HIGH", "error", []string{"BAD_PRACTICE"}, report.SevHigh},
		{"warning+security → HIGH", "warning", []string{"SECURITY"}, report.SevHigh},
		{"warning no security → MEDIUM", "warning", []string{}, report.SevMedium},
		{"note → LOW", "note", []string{}, report.SevLow},
		{"unknown → INFO", "unknown", []string{}, report.SevInfo},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := mapSARIFLevel(tt.level, tt.tags)
			if got != tt.wantSeverity {
				t.Errorf("mapSARIFLevel(%q, %v) = %q, want %q",
					tt.level, tt.tags, got, tt.wantSeverity)
			}
		})
	}
}

func TestInferJavaCategory(t *testing.T) {
	tests := []struct {
		checkID string
		want    string
	}{
		{"sql_nonconstant_string", "sql-injection"},
		{"sqlinjection_formatted", "sql-injection"},
		{"xss_reflected_output", "xss"},
		{"deserialization_readobject", "insecure-deserialization"},
		{"xxe_xml_parsing", "xxe"},
		{"command_injection_runtime_exec", "command-injection"},
		{"crypto_weak_cipher", "weak-crypto"},
		{"md5_usage", "weak-crypto"},
		{"path_traversal_file", "path-traversal"},
		{"hardcoded_password", "hardcoded-secret"},
		{"hardcoded_secret_key", "hardcoded-secret"},
		{"unknown_rule_type", "security"},
	}
	for _, tt := range tests {
		t.Run(tt.checkID, func(t *testing.T) {
			got := inferJavaCategory(tt.checkID)
			if got != tt.want {
				t.Errorf("inferJavaCategory(%q) = %q, want %q", tt.checkID, got, tt.want)
			}
		})
	}
}

func TestInferJavaCategoryFromTags(t *testing.T) {
	tests := []struct {
		name   string
		ruleID string
		tags   []string
		want   string
	}{
		{"security tag → inferred", "custom_sql_injection_detector", []string{"SECURITY"}, "sql-injection"},
		{"bad_practice → generic", "some_check", []string{"BAD_PRACTICE"}, "security"},
		{"correctness → generic", "null_check", []string{"CORRECTNESS"}, "security"},
		{"no tags → inferred", "sql_injection_check", nil, "sql-injection"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := inferJavaCategoryFromTags(tt.ruleID, tt.tags)
			if got != tt.want {
				t.Errorf("inferJavaCategoryFromTags(%q, %v) = %q, want %q",
					tt.ruleID, tt.tags, got, tt.want)
			}
		})
	}
}

func TestFindSpotBugsHome(t *testing.T) {
	// Should return non-empty only if spotbugs is actually installed
	home := findSpotBugsHome()
	t.Logf("spotbugs home: %q", home)
	// Not asserting — depends on environment
}

func TestFindFindSecBugsJar(t *testing.T) {
	jar := findFindSecBugsJar()
	t.Logf("findsecbugs jar: %q", jar)
	// Not asserting — depends on environment
}

func TestFindJavaClasses(t *testing.T) {
	// Should return "" for a directory without compiled classes
	path := findJavaClasses(t.TempDir())
	if path != "" {
		t.Errorf("expected empty for temp dir with no classes, got %q", path)
	}
}
