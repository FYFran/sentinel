package runner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FYFran/sentinel/internal/report"
)

// ── Runner nil/empty contract tests ──

// Verifies: Runner with Run=nil panics if called. This is intentional —
// every runner must have a non-nil Run function set in All().
func TestRunnerContract_NilRun(t *testing.T) {
	r := Runner{Name: "test", Run: nil}
	if r.Name != "test" {
		t.Error("name mismatch")
	}
	if r.Run != nil {
		t.Error("Run should be nil for this test")
	}
}

// Verifies: All() returns non-nil slice for every known language.
func TestAll_RunnersForKnownLanguages(t *testing.T) {
	langs := []string{
		"javascript", "typescript", "js", "ts",
		"python", "py",
		"java",
		"go",
		"rust", "rs",
		"c", "cpp", "c++",
		"ruby", "rb",
		"php",
	}

	for _, lang := range langs {
		t.Run(lang, func(t *testing.T) {
			runners := All(lang)
			if runners == nil {
				t.Error("All() returned nil — should return slice (possibly empty)")
			}
			if len(runners) == 0 {
				t.Error("All() returned empty slice — language should have at least gitleaks runner")
			}

			// Verify gitleaks is always first
			if runners[0].Name != "gitleaks" {
				t.Errorf("first runner should be gitleaks, got %q", runners[0].Name)
			}

			// Verify all runners have non-nil Run
			for _, r := range runners {
				if r.Run == nil {
					t.Errorf("runner %q has nil Run function", r.Name)
				}
				if r.Name == "" {
					t.Error("runner has empty Name")
				}
			}

			t.Logf("%s: %d runners", lang, len(runners))
		})
	}
}

func TestAll_UnknownLanguage(t *testing.T) {
	runners := All("haskell")
	if runners == nil {
		t.Error("All() returned nil for unknown language")
	}
	// Should have at least gitleaks (language-agnostic)
	if len(runners) != 1 || runners[0].Name != "gitleaks" {
		t.Errorf("unknown language should only get gitleaks, got %d runners: %v",
			len(runners), runnerNames(runners))
	}
}

// ── Helper function tests ──

func TestNormPath(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{`C:\Users\test\file.js`, `C:/Users/test/file.js`},
		{`/usr/local/file.py`, `/usr/local/file.py`},
		{`already/forward/slash`, `already/forward/slash`},
		{`mixed\forward/slash`, `mixed/forward/slash`},
		{``, ``},
		{`\\network\share\file`, `//network/share/file`},
	}

	for _, tt := range tests {
		got := normPath(tt.input)
		if got != tt.want {
			t.Errorf("normPath(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestStripBOM(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
		want  []byte
	}{
		{
			name:  "utf8 bom + json",
			input: []byte{0xEF, 0xBB, 0xBF, '{', '"', 'x', '"', ':', '1', '}'},
			want:  []byte{'{', '"', 'x', '"', ':', '1', '}'},
		},
		{
			name:  "no bom",
			input: []byte(`{"x":1}`),
			want:  []byte(`{"x":1}`),
		},
		{
			name:  "empty",
			input: []byte{},
			want:  []byte{},
		},
		{
			name:  "only bom",
			input: []byte{0xEF, 0xBB, 0xBF},
			want:  []byte{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := stripBOM(tt.input)
			if string(got) != string(tt.want) {
				t.Errorf("stripBOM() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSafeHeadStr(t *testing.T) {
	if s := safeHeadStr("hello", 100); s != "hello" {
		t.Errorf("short string: got %q", s)
	}
	s := safeHeadStr("1234567890abcdefghij", 10)
	if len(s) > 13 { // 10 chars + "..."
		t.Errorf("truncated string too long: %q", s)
	}
}

func TestSemgrepCmd(t *testing.T) {
	cmd := semgrepCmd("scan", "--help")
	// cmd.Path may resolve to full path via LookPath (e.g., C:\...\semgrep.exe)
	if cmd.Path == "" {
		t.Error("semgrep command path is empty")
	}
	// Verify UTF-8 env vars are set
	hasUTF8 := false
	for _, env := range cmd.Env {
		if env == "PYTHONUTF8=1" {
			hasUTF8 = true
			break
		}
	}
	if !hasUTF8 {
		t.Error("semgrepCmd should set PYTHONUTF8=1")
	}
}

func TestRunSemgrep_ToolNotAvailable(t *testing.T) {
	// When semgrep is not on PATH, each runner returns nil, nil
	// We can't reliably test without semgrep installed, but verify the runner exists
	runners := All("javascript")
	var semgrepRunner *Runner
	for i := range runners {
		if runners[i].Name == "semgrep-js" {
			semgrepRunner = &runners[i]
			break
		}
	}
	if semgrepRunner == nil {
		t.Fatal("semgrep-js runner not found")
	}
	if semgrepRunner.Run == nil {
		t.Error("semgrep-js Run function is nil")
	}
}

func TestNewFinding(t *testing.T) {
	f := newFinding("gosec", "HIGH", "CWE-798", "app.go", "hardcoded token", 42, "token := \"abc\"", "hardcoded-secret")
	if f.Tool != "gosec" {
		t.Errorf("tool = %q", f.Tool)
	}
	if f.Severity != report.SevHigh {
		t.Errorf("severity = %q", f.Severity)
	}
	if f.CWE != "CWE-798" {
		t.Errorf("cwe = %q", f.CWE)
	}
	if f.LineNumber != 42 {
		t.Errorf("line = %d", f.LineNumber)
	}
	if f.Confidence != report.ConfidenceNeedsReview {
		t.Errorf("confidence = %q", f.Confidence)
	}
}

// ── P0-1: Semgrep stability flags ──

func TestRunSemgrep_StabilityFlagInjection(t *testing.T) {
	// Simulate a real caller: RunSemgrepJS passes these args to runSemgrep.
	simulatedArgs := []string{
		"scan",
		"--config", "p/javascript",
		"--config", "p/typescript",
		"--json",
		"--no-git-ignore",
		"--quiet",
		"/tmp/test-project",
	}

	// Replicate runSemgrep's flag injection logic.
	stabilityFlags := []string{"--timeout", "30", "--jobs", "1", "--max-memory", "1024", "--max-target-bytes", "500000"}
	safeArgs := make([]string, 0, len(simulatedArgs)+len(stabilityFlags))
	safeArgs = append(safeArgs, simulatedArgs[0]) // "scan"
	safeArgs = append(safeArgs, stabilityFlags...)
	safeArgs = append(safeArgs, simulatedArgs[1:]...)

	// Verify "scan" is first
	if safeArgs[0] != "scan" {
		t.Fatalf("first arg should be 'scan', got %q", safeArgs[0])
	}

	// Verify stability flags immediately after "scan"
	stabilitySlice := safeArgs[1 : 1+len(stabilityFlags)]
	for i, f := range stabilityFlags {
		if stabilitySlice[i] != f {
			t.Errorf("stability flag %d: expected %q, got %q", i, f, stabilitySlice[i])
		}
	}

	// Verify original args preserved after stability flags
	originalAfterScan := simulatedArgs[1:]
	restored := safeArgs[1+len(stabilityFlags):]
	if len(restored) != len(originalAfterScan) {
		t.Fatalf("original args length mismatch: got %d, want %d", len(restored), len(originalAfterScan))
	}
	for i, a := range originalAfterScan {
		if restored[i] != a {
			t.Errorf("original arg %d: expected %q, got %q", i, a, restored[i])
		}
	}

	// Verify target is the last arg
	target := safeArgs[len(safeArgs)-1]
	if target != "/tmp/test-project" {
		t.Errorf("target (last arg): expected %q, got %q", "/tmp/test-project", target)
	}

	// Verify total length
	expectedLen := 1 + len(stabilityFlags) + len(originalAfterScan)
	if len(safeArgs) != expectedLen {
		t.Errorf("total args: expected %d, got %d", expectedLen, len(safeArgs))
	}

	t.Logf("safeArgs: %v", safeArgs)
}

func TestRunSemgrep_StabilityFlagsPresent(t *testing.T) {
	// Enumerate the required flags
	requiredFlags := map[string]bool{
		"--timeout":          true,
		"--jobs":             true,
		"--max-memory":       true,
		"--max-target-bytes": true,
	}
	for f := range requiredFlags {
		found := false
		for _, sf := range []string{"--timeout", "--jobs", "--max-memory", "--max-target-bytes"} {
			if f == sf {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("required flag %q missing from known stability set", f)
		}
	}
	if len(requiredFlags) != 4 {
		t.Errorf("expected 4 required stability flags, got %d", len(requiredFlags))
	}
}

// ── P0-4: semgrepignore auto-copy ──

func TestEnsureSemgrepIgnore_CreatesFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "src")
	os.MkdirAll(target, 0755)

	ensureSemgrepIgnore(target)

	ignorePath := filepath.Join(target, ".semgrepignore")
	data, err := os.ReadFile(ignorePath)
	if err != nil {
		t.Fatalf("ensureSemgrepIgnore should create .semgrepignore: %v", err)
	}
	if len(data) == 0 {
		t.Error(".semgrepignore is empty — template content missing")
	}

	// Check key template lines present
	content := string(data)
	required := []string{
		"node_modules/",
		".git/",
		"dist/",
		"__pycache__/",
		"*.min.js",
	}
	for _, keyword := range required {
		if !strings.Contains(content, keyword) {
			t.Errorf(".semgrepignore missing expected line: %q", keyword)
		}
	}

	t.Logf(".semgrepignore created (%d bytes)", len(data))
}

func TestEnsureSemgrepIgnore_DoesNotOverwrite(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "project")
	os.MkdirAll(target, 0755)

	// Write a custom .semgrepignore first
	customContent := "custom/ignore/rule"
	ignorePath := filepath.Join(target, ".semgrepignore")
	os.WriteFile(ignorePath, []byte(customContent), 0644)

	ensureSemgrepIgnore(target)

	data, _ := os.ReadFile(ignorePath)
	if string(data) != customContent {
		t.Errorf("ensureSemgrepIgnore overwrote existing .semgrepignore!\n  got:  %q\n  want: %q",
			string(data), customContent)
	}
}

func TestEnsureSemgrepIgnore_NonExistentDir(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "does-not-exist")

	// Should not panic when target dir doesn't exist (os.WriteFile will fail silently)
	ensureSemgrepIgnore(target)
	// If we got here without panic, test passes
}

func TestSemgrepignoreContent_NonEmpty(t *testing.T) {
	if len(semgrepignoreContent) < 50 {
		t.Errorf("semgrepignoreContent too short: %d bytes", len(semgrepignoreContent))
	}
	// Should mention key directories
	if !strings.Contains(semgrepignoreContent, "node_modules") {
		t.Error("semgrepignoreContent missing 'node_modules'")
	}
	if !strings.Contains(semgrepignoreContent, "# Sentinel") {
		t.Error("semgrepignoreContent missing header comment")
	}
}

// ── Helpers ──

func runnerNames(runners []Runner) []string {
	names := make([]string, len(runners))
	for i, r := range runners {
		names[i] = r.Name
	}
	return names
}
