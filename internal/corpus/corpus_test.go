package corpus

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadCorpus(t *testing.T) {
	// Find corpus root relative to module root
	corpusRoot := filepath.Join("..", "..", "testdata", "corpus")
	if _, err := os.Stat(corpusRoot); os.IsNotExist(err) {
		t.Skipf("corpus root not found: %s (run from module root)", corpusRoot)
	}

	entries, err := LoadCorpus(corpusRoot)
	if err != nil {
		t.Fatalf("LoadCorpus: %v", err)
	}

	if len(entries) == 0 {
		t.Fatal("corpus is empty — expected annotated test files")
	}

	stats := ComputeStats(entries)
	t.Logf("Corpus stats: %d files, %d ruleids, %d oks",
		stats.TotalFiles, stats.TotalRuleIDs, stats.TotalOKs)
	t.Logf("Categories: %v", Categories(entries))
	t.Logf("Languages:")
	for lang, count := range stats.ByLanguage {
		t.Logf("  %s: %d files", lang, count)
	}
	for cat, count := range stats.ByCategory {
		t.Logf("  category %s: %d ruleid annotations, languages: %v",
			cat, count, LanguageForCategory(entries, cat))
	}

	// Verify every entry has at least one annotation
	for _, e := range entries {
		if len(e.Annotations) == 0 {
			t.Errorf("%s: has no annotations — add sentinel-ruleid: or sentinel-ok:", e.Path)
		}
		for _, a := range e.Annotations {
			if a.Category == "" {
				t.Errorf("%s:%d: empty category", e.Path, a.Line)
			}
			if a.Language == "" {
				t.Errorf("%s:%d: language not detected", e.Path, a.Line)
			}
		}
	}
}

func TestDetectLanguage(t *testing.T) {
	tests := []struct {
		path string
		want string
	}{
		{"app.js", "javascript"},
		{"component.tsx", "typescript"},
		{"main.py", "python"},
		{"Service.java", "java"},
		{"main.go", "go"},
		{"lib.rs", "rust"},
		{"util.c", "c"},
		{"engine.cpp", "cpp"},
		{"model.rb", "ruby"},
		{"index.php", "php"},
		{"config.yaml", "unknown"},
		{"", "unknown"},
	}
	for _, tt := range tests {
		got := DetectLanguage(tt.path)
		if got != tt.want {
			t.Errorf("DetectLanguage(%q) = %q, want %q", tt.path, got, tt.want)
		}
	}
}

func TestParseAnnotations(t *testing.T) {
	// Create a temp file with annotations
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "test.js")
	content := `// sentinel-ruleid: sql-injection cwe: CWE-89 severity: CRITICAL
const query = "SELECT * FROM users WHERE id = " + userId;

// sentinel-ok: sql-injection
const safe = "SELECT * FROM users WHERE id = ?";

// sentinel-ruleid: xss
element.innerHTML = userInput;

// sentinel-ok: xss
element.textContent = userInput;
`
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	annotations, err := ParseAnnotations(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(annotations) != 4 {
		t.Fatalf("expected 4 annotations, got %d", len(annotations))
	}

	// First annotation: sql-injection ruleid
	a0 := annotations[0]
	if a0.Type != "ruleid" || a0.Category != "sql-injection" {
		t.Errorf("a0: %s/%s", a0.Type, a0.Category)
	}
	if a0.CWE != "CWE-89" {
		t.Errorf("a0 CWE = %q", a0.CWE)
	}
	if a0.Severity != "CRITICAL" {
		t.Errorf("a0 severity = %q", a0.Severity)
	}
	if a0.Language != "javascript" {
		t.Errorf("a0 language = %q", a0.Language)
	}
	// Line should be the code line (comment line + 1)
	if a0.Line != 2 {
		t.Errorf("a0 line = %d, want 2 (code line after annotation)", a0.Line)
	}

	// Second: sql-injection ok
	a1 := annotations[1]
	if a1.Type != "ok" || a1.Category != "sql-injection" {
		t.Errorf("a1: %s/%s", a1.Type, a1.Category)
	}

	// Third: xss ruleid
	a2 := annotations[2]
	if a2.Type != "ruleid" || a2.Category != "xss" {
		t.Errorf("a2: %s/%s", a2.Type, a2.Category)
	}

	// Fourth: xss ok
	a3 := annotations[3]
	if a3.Type != "ok" || a3.Category != "xss" {
		t.Errorf("a3: %s/%s", a3.Type, a3.Category)
	}
}

func TestIsComment(t *testing.T) {
	tests := []struct {
		line string
		lang string
		want bool
	}{
		{"// comment", "javascript", true},
		{"// also comment", "go", true},
		{"# python comment", "python", true},
		{"# ruby comment", "ruby", true},
		{"// indented comment", "java", true}, // ParseAnnotations trims whitespace first
		{"const x = y;", "javascript", false},
		{"print('not comment')", "python", false},
	}
	for _, tt := range tests {
		got := isComment(tt.line, tt.lang)
		if got != tt.want {
			t.Errorf("isComment(%q, %q) = %v, want %v", tt.line, tt.lang, got, tt.want)
		}
	}
}
