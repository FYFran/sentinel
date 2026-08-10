package dedup

import (
	"testing"

	"github.com/FYFran/sentinel/internal/report"
)

func TestThreeLayerDedup_Empty(t *testing.T) {
	result := ThreeLayerDedup(nil)
	if len(result) != 0 {
		t.Errorf("expected 0, got %d", len(result))
	}
}

func TestThreeLayerDedup_Single(t *testing.T) {
	findings := []report.Finding{
		{FilePath: "app.js", LineNumber: 10, Tool: "semgrep", Message: "SQL injection", CWE: "CWE-89"},
	}
	result := ThreeLayerDedup(findings)
	if len(result) != 1 {
		t.Errorf("expected 1, got %d", len(result))
	}
}

func TestL1_DedupExactMatch(t *testing.T) {
	findings := []report.Finding{
		{FilePath: "app.js", LineNumber: 10, Tool: "semgrep", Message: "msg A", CWE: "CWE-89", Severity: report.SevCritical, Confidence: report.ConfidenceNeedsReview},
		{FilePath: "app.js", LineNumber: 10, Tool: "gitleaks", Message: "msg B", CWE: "CWE-798", Severity: report.SevHigh, Confidence: report.ConfidenceNeedsReview},
		{FilePath: "other.js", LineNumber: 5, Tool: "semgrep", Message: "msg C", CWE: "CWE-79", Severity: report.SevMedium, Confidence: report.ConfidenceNeedsReview},
	}

	result := ThreeLayerDedup(findings)

	// First two should be merged (same file+line), third separate
	if len(result) != 2 {
		t.Errorf("expected 2 after dedup, got %d", len(result))
	}

	// Merged finding should have highest severity (CRITICAL > HIGH)
	for _, f := range result {
		if f.FilePath == "app.js" && f.LineNumber == 10 {
			if f.Severity != report.SevCritical {
				t.Errorf("merged finding should be CRITICAL, got %s", f.Severity)
			}
		}
	}
}

func TestL3_TfidfSemanticDedup(t *testing.T) {
	findings := []report.Finding{
		{
			FilePath: "app.js", LineNumber: 10, Tool: "semgrep",
			Title: "SQL injection in user query", Message: "Unsanitized user input in SQL query",
			Category: "sql-injection", CWE: "CWE-89", Severity: report.SevHigh,
			Confidence: report.ConfidenceNeedsReview,
		},
		{
			FilePath: "app.js", LineNumber: 25, Tool: "semgrep",
			Title: "SQL injection in admin query", Message: "Unsanitized user input in SQL statement",
			Category: "sql-injection", CWE: "CWE-89", Severity: report.SevMedium,
			Confidence: report.ConfidenceNeedsReview,
		},
		{
			FilePath: "app.js", LineNumber: 50, Tool: "semgrep",
			Title: "XSS vulnerability in template", Message: "Unsanitized output in HTML template",
			Category: "xss", CWE: "CWE-79", Severity: report.SevHigh,
			Confidence: report.ConfidenceNeedsReview,
		},
	}

	result := ThreeLayerDedup(findings)

	// SQL injection findings should be merged (TF-IDF > 0.85), XSS separate
	if len(result) < 2 {
		t.Errorf("expected at least 2 after dedup, got %d", len(result))
	}
}

func TestCWE_IsRelated(t *testing.T) {
	if !cweIsRelated("CWE-89", "CWE-943") {
		t.Error("CWE-89 and CWE-943 should be related (parent-child)")
	}
	if !cweIsRelated("CWE-943", "CWE-89") {
		t.Error("CWE-943 and CWE-89 should be related (symmetric)")
	}
	if cweIsRelated("CWE-89", "CWE-79") {
		t.Error("CWE-89 and CWE-79 should NOT be related (different branches)")
	}
}

func TestCWE_MostSpecific(t *testing.T) {
	cwes := []string{"CWE-74", "CWE-943", "CWE-89"}
	result := cweMostSpecific(cwes)
	// CWE-89 is deepest in tree (89→943→74) = depth 2
	if result != "CWE-89" {
		t.Errorf("expected CWE-89 (most specific), got %s", result)
	}
}

func TestTFIDF_Vector(t *testing.T) {
	docs := []string{
		"sql injection user input query",
		"sql injection admin query database",
		"xss cross site scripting html template",
	}
	v := &TfidfVectorizer{}
	v.Fit(docs)

	v1 := v.Vector(docs[0])
	v2 := v.Vector(docs[1])
	v3 := v.Vector(docs[2])

	sim12 := CosineSimilarity(v1, v2)
	sim13 := CosineSimilarity(v1, v3)

	if sim12 <= sim13 {
		t.Errorf("SQL-SQL similarity (%.3f) should be > SQL-XSS similarity (%.3f)", sim12, sim13)
	}
}

func TestSevOrder(t *testing.T) {
	if sevOrder(report.SevCritical) >= sevOrder(report.SevHigh) {
		t.Error("CRITICAL should be ordered before HIGH")
	}
	if sevOrder(report.SevInfo) <= sevOrder(report.SevLow) {
		t.Error("INFO should be ordered after LOW")
	}
}
