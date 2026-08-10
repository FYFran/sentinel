package scan

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/FYFran/sentinel/internal/report"
	"github.com/FYFran/sentinel/internal/score"
)

// ── Always-run tests (no external tools needed) ──

func TestRun_EmptyProject(t *testing.T) {
	dir := t.TempDir()
	result := Run(dir)

	if result.Score != 100 {
		t.Errorf("score = %d, want 100 (empty project)", result.Score)
	}
	if len(result.Findings) != 0 {
		t.Errorf("findings = %d, want 0", len(result.Findings))
	}
	if result.ScannedFiles != 0 {
		t.Errorf("scannedFiles = %d, want 0", result.ScannedFiles)
	}
	if result.DurationMs <= 0 {
		t.Error("duration should be > 0")
	}
	t.Logf("empty: lang=%s score=%d dur=%dms", result.Language, result.Score, result.DurationMs)
}

func TestRun_ScoreRange(t *testing.T) {
	tests := []struct {
		name     string
		findings []report.Finding
	}{
		{"nil", nil},
		{"empty", []report.Finding{}},
		{"single CRITICAL", []report.Finding{{Severity: report.SevCritical, Tool: "test"}}},
		{"single HIGH", []report.Finding{{Severity: report.SevHigh, Tool: "test"}}},
		{"single LOW", []report.Finding{{Severity: report.SevLow, Tool: "test"}}},
		{"single INFO", []report.Finding{{Severity: report.SevInfo, Tool: "test"}}},
		{"5 CRITICAL", makeFindings(report.SevCritical, 5)},
		{"10 LOW", makeFindings(report.SevLow, 10)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := score.Calculate(tt.findings)
			if s < 0 || s > 100 {
				t.Errorf("score = %d out of range [0,100]", s)
			}
		})
	}
}

// ── Integration tests (require external tools, skipped in -short) ──

func TestRun_SingleJSFile(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping: requires external tools (eslint)")
	}
	dir := t.TempDir()
	writeTestFile(t, dir, "app.js", "const x = 1;")

	result := Run(dir)

	if result.ScannedFiles < 1 {
		t.Errorf("scannedFiles = %d, want >= 1", result.ScannedFiles)
	}
	if result.Language != "javascript" && result.Language != "typescript" {
		t.Errorf("language = %q, want javascript", result.Language)
	}
	if result.Score < 0 || result.Score > 100 {
		t.Errorf("score out of range: %d", result.Score)
	}
	t.Logf("single JS: lang=%s score=%d findings=%d files=%d dur=%dms",
		result.Language, result.Score, len(result.Findings), result.ScannedFiles, result.DurationMs)
}

func TestRun_SinglePythonFile(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping: requires external tools")
	}
	dir := t.TempDir()
	writeTestFile(t, dir, "main.py", "print('hello')")

	result := Run(dir)

	if result.Language != "python" {
		t.Errorf("language = %q, want python", result.Language)
	}
	t.Logf("single PY: lang=%s score=%d dur=%dms", result.Language, result.Score, result.DurationMs)
}

func TestRun_SingleGoFile(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping: requires external tools (gosec)")
	}
	dir := t.TempDir()
	writeTestFile(t, dir, "main.go", "package main\nfunc main() { println(\"hello\") }")

	result := Run(dir)

	if result.Language != "go" {
		t.Errorf("language = %q, want go", result.Language)
	}
	t.Logf("single GO: lang=%s score=%d dur=%dms", result.Language, result.Score, result.DurationMs)
}

func TestRun_MultiLanguageProject(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping: requires external tools")
	}
	dir := t.TempDir()
	writeTestFile(t, dir, "app.js", "const x = 1;")
	writeTestFile(t, dir, "util.py", "x = 1")

	result := Run(dir)

	if result.ScannedFiles < 2 {
		t.Errorf("scannedFiles = %d, want >= 2", result.ScannedFiles)
	}
	t.Logf("multi-lang: lang=%s score=%d files=%d", result.Language, result.Score, result.ScannedFiles)
}

func TestRun_ResultFieldsPopulated(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping: requires external tools")
	}
	dir := t.TempDir()
	writeTestFile(t, dir, "app.js", "const x = 1;")

	result := Run(dir)

	checks := []struct {
		field string
		ok    bool
	}{
		{"Target", result.Target != ""},
		{"Language", result.Language != ""},
		{"Score >= 0", result.Score >= 0},
		{"Score <= 100", result.Score <= 100},
		{"ScannedFiles >= 0", result.ScannedFiles >= 0},
		{"DurationMs > 0", result.DurationMs > 0},
		{"Findings != nil", result.Findings != nil},
		{"Suppressed != nil", result.Suppressed != nil},
	}
	for _, c := range checks {
		if !c.ok {
			t.Errorf("field %s failed validation", c.field)
		}
	}
}

func TestRun_UnicodeFilenames(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping: requires external tools")
	}
	dir := t.TempDir()
	writeTestFile(t, dir, "中文文件名.js", "const x = 1;")
	writeTestFile(t, dir, "emoji_test.js", "const y = 2;")

	result := Run(dir)

	if result.Score < 0 || result.Score > 100 {
		t.Errorf("score out of range: %d", result.Score)
	}
	t.Logf("unicode: lang=%s score=%d files=%d", result.Language, result.Score, result.ScannedFiles)
}

func TestRun_DeeplyNestedDirectory(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping: requires external tools")
	}
	dir := t.TempDir()
	nested := filepath.Join(dir, "a", "b", "c", "d", "e")
	if err := os.MkdirAll(nested, 0755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, nested, "deep.js", "const z = 3;")

	result := Run(dir)

	if result.ScannedFiles < 1 {
		t.Errorf("should find file in nested directory, got %d files", result.ScannedFiles)
	}
	t.Logf("nested: lang=%s files=%d dur=%dms", result.Language, result.ScannedFiles, result.DurationMs)
}

func TestRun_PathWithSpaces(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping: requires external tools")
	}
	dir := t.TempDir()
	sub := filepath.Join(dir, "my project with spaces")
	if err := os.MkdirAll(sub, 0755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, sub, "app.js", "console.log('hello');")

	result := Run(sub)

	if result.Score < 0 || result.Score > 100 {
		t.Errorf("score out of range: %d", result.Score)
	}
	t.Logf("space-path: lang=%s score=%d dur=%dms", result.Language, result.Score, result.DurationMs)
}

func TestRun_MultipleFilesProject(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping: requires external tools")
	}
	dir := t.TempDir()
	for i := 0; i < 20; i++ {
		name := filepath.Join(dir, "src", "components", formatTestName(i))
		writeTestFile(t, filepath.Dir(name), filepath.Base(name), "// component "+string(rune('0'+i%10)))
	}

	result := Run(dir)

	if result.ScannedFiles < 20 {
		t.Errorf("scannedFiles = %d, want >= 20", result.ScannedFiles)
	}
	t.Logf("multi-file: lang=%s files=%d dur=%dms", result.Language, result.ScannedFiles, result.DurationMs)
}

// ── Helpers ──

func writeTestFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
}

func makeFindings(sev report.Severity, n int) []report.Finding {
	f := make([]report.Finding, n)
	for i := range f {
		f[i] = report.Finding{
			Severity:   sev,
			Tool:       "test",
			FilePath:   "test.js",
			LineNumber: i + 1,
			Confidence: report.ConfidenceNeedsReview,
		}
	}
	return f
}

func formatTestName(i int) string {
	letters := []byte("abcdefghij")
	return string(letters[i%10]) + string(letters[(i/10)%10]) + ".js"
}
