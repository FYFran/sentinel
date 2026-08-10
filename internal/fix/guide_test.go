package fix

import (
	"testing"

	"github.com/FYFran/sentinel/internal/report"
)

func TestGenerate_KnownCategory(t *testing.T) {
	f := &report.Finding{
		Category:   "sql-injection",
		Title:      "SQL injection in query",
		FilePath:   "app.js",
		LineNumber: 42,
	}

	guide := Generate(f)
	if guide == nil {
		t.Fatal("expected non-nil guide")
	}
	if guide.WhatItMeans == "" {
		t.Error("what_it_means should not be empty")
	}
	if guide.Consequence == "" {
		t.Error("consequence should not be empty")
	}
	if guide.HowToFix == "" {
		t.Error("how_to_fix should not be empty")
	}
	if guide.FixCode == "" {
		t.Error("fix_code should not be empty")
	}
	if guide.Difficulty == "" {
		t.Error("difficulty should not be empty")
	}
	if guide.TimeEstimate == "" {
		t.Error("time_estimate should not be empty")
	}
	// Should contain file:line context in fix code
	if guide.FixCode[:3] != "// " {
		t.Error("fix_code should start with file:line comment")
	}
}

func TestGenerate_Fallback(t *testing.T) {
	f := &report.Finding{
		Category: "unknown-weird-category",
		Title:    "Something strange",
	}

	guide := Generate(f)
	if guide == nil {
		t.Fatal("expected fallback guide, got nil")
	}
	if guide.WhatItMeans == "" {
		t.Error("fallback guide should have content")
	}
}

func TestGenerate_AllCategories(t *testing.T) {
	categories := []string{
		"rls-missing", "cors-misconfig", "jwt-misconfig",
		"debug-exposure", "sql-injection", "hardcoded-secret",
		"information-exposure", "code-injection", "weak-crypto",
		"missing-auth", "secret-detected", "security",
	}
	for _, cat := range categories {
		f := &report.Finding{Category: cat, Title: "test"}
		guide := Generate(f)
		if guide == nil {
			t.Errorf("category %q: expected guide, got nil", cat)
		}
		if guide.WhatItMeans == "" {
			t.Errorf("category %q: what_it_means empty", cat)
		}
	}
}

func TestApplyAll(t *testing.T) {
	findings := []report.Finding{
		{Category: "sql-injection", Title: "SQLi", FilePath: "a.js", LineNumber: 1},
		{Category: "xss", Title: "XSS", FilePath: "b.js", LineNumber: 5},
	}
	result := ApplyAll(findings)
	if len(result) != 2 {
		t.Errorf("expected 2, got %d", len(result))
	}
	for i, f := range result {
		if f.FixGuide == nil {
			t.Errorf("finding %d: fix_guide is nil", i)
		}
	}
}
