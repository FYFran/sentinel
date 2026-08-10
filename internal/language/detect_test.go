package language

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDetect_JavaScript(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "app.js"), []byte("console.log('hi')"), 0644)
	os.WriteFile(filepath.Join(dir, "util.js"), []byte("module.exports = {}"), 0644)

	lang := Detect(dir)
	if lang != "javascript" {
		t.Errorf("expected javascript, got %s", lang)
	}
}

func TestDetect_TypeScript(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "app.ts"), []byte("const x: number = 1;"), 0644)
	os.WriteFile(filepath.Join(dir, "util.ts"), []byte("export {}"), 0644)
	os.WriteFile(filepath.Join(dir, "test.js"), []byte("var x = 1;"), 0644)

	lang := Detect(dir)
	if lang != "typescript" {
		t.Errorf("expected typescript (higher priority), got %s", lang)
	}
}

func TestDetect_MixedPriority(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main"), 0644)
	os.WriteFile(filepath.Join(dir, "app.ts"), []byte("const x = 1;"), 0644)
	os.WriteFile(filepath.Join(dir, "script.py"), []byte("print('hi')"), 0644)

	lang := Detect(dir)
	// TypeScript > Python > Go in priority
	if lang != "typescript" {
		t.Errorf("expected typescript (higher priority), got %s", lang)
	}
}

func TestDetect_Empty(t *testing.T) {
	dir := t.TempDir()
	lang := Detect(dir)
	if lang != "unknown" {
		t.Errorf("expected unknown, got %s", lang)
	}
}

func TestDetect_SkipsNodeModules(t *testing.T) {
	dir := t.TempDir()
	nm := filepath.Join(dir, "node_modules", "foo")
	os.MkdirAll(nm, 0755)
	os.WriteFile(filepath.Join(nm, "index.js"), []byte("module.exports = {}"), 0644)
	os.WriteFile(filepath.Join(dir, "app.py"), []byte("print('hi')"), 0644)

	lang := Detect(dir)
	if lang != "python" {
		t.Errorf("should skip node_modules, detect python, got %s", lang)
	}
}

func TestCountFiles(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.js"), []byte(""), 0644)
	os.WriteFile(filepath.Join(dir, "b.js"), []byte(""), 0644)
	os.WriteFile(filepath.Join(dir, "c.ts"), []byte(""), 0644)

	counts := CountFiles(dir)
	if counts["javascript"] != 2 {
		t.Errorf("expected 2 js files, got %d", counts["javascript"])
	}
	if counts["typescript"] != 1 {
		t.Errorf("expected 1 ts file, got %d", counts["typescript"])
	}
}

// ── P0-2: Hidden/vendor directory exclusion ──

func TestSkippedDirNames_Completeness(t *testing.T) {
	// All 14 directories from NEXT_SESSION.md P0-2 must be present
	required := []string{
		".git", ".svn", "node_modules", "__pycache__",
		"vendor", "dist", "build", ".next",
		".nuxt", "target", ".tox", ".venv",
		"venv", ".pytest_cache",
	}
	for _, name := range required {
		if !skippedDirNames[name] {
			t.Errorf("skippedDirNames missing required entry: %q", name)
		}
	}
	if len(skippedDirNames) < 14 {
		t.Errorf("skippedDirNames has %d entries, want at least 14", len(skippedDirNames))
	}
	t.Logf("skippedDirNames: %d entries", len(skippedDirNames))
}

func TestDetect_SkipsAllVendorDirs(t *testing.T) {
	// Create a project with source files and 14 vendor dirs, each with noise files
	dir := t.TempDir()

	// One real source file
	os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main"), 0644)

	// Create each vendor dir with fake source files inside
	for _, skipDir := range []string{
		".git", ".svn", "node_modules", "__pycache__",
		"vendor", "dist", "build", ".next",
		".nuxt", "target", ".tox", ".venv",
		"venv", ".pytest_cache",
	} {
		sub := filepath.Join(dir, skipDir)
		os.MkdirAll(sub, 0755)
		// Put a .py file in each — if not skipped, python would outrank go
		os.WriteFile(filepath.Join(sub, "noise.py"), []byte("print('noise')"), 0644)
	}

	lang := Detect(dir)
	if lang != "go" {
		t.Errorf("should detect go (not polluted by vendor dirs), got %s", lang)
	}
}

func TestDetect_SkipsDotFiles(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, ".eslintrc.js"), []byte("module.exports={}"), 0644)
	os.WriteFile(filepath.Join(dir, ".babelrc"), []byte("{}"), 0644)
	os.WriteFile(filepath.Join(dir, ".prettierrc"), []byte("{}"), 0644)
	os.WriteFile(filepath.Join(dir, "app.py"), []byte("print('hi')"), 0644)

	lang := Detect(dir)
	// Dot-files with .js extension should not count as javascript files
	if lang != "python" {
		t.Errorf("dot-files should be skipped, expected python, got %s", lang)
	}
}

func TestCountFiles_ExcludesSkippedDirs(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "app.js"), []byte(""), 0644)

	nm := filepath.Join(dir, "node_modules", "lib")
	os.MkdirAll(nm, 0755)
	os.WriteFile(filepath.Join(nm, "vendor.js"), []byte(""), 0644)
	os.WriteFile(filepath.Join(nm, "helper.ts"), []byte(""), 0644)

	counts := CountFiles(dir)
	// Only app.js in root, nothing from node_modules
	if counts["javascript"] != 1 {
		t.Errorf("CountFiles should count 1 js (root only), got %d", counts["javascript"])
	}
	if counts["typescript"] != 0 {
		t.Errorf("CountFiles should count 0 ts (node_modules skipped), got %d", counts["typescript"])
	}
}

func TestDetect_SkipsNestedSkippedDirs(t *testing.T) {
	// node_modules/a/b/c/d/noise.js should all be skipped
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main"), 0644)

	deep := filepath.Join(dir, "node_modules", "@scope", "pkg", "dist", "src")
	os.MkdirAll(deep, 0755)
	os.WriteFile(filepath.Join(deep, "index.js"), []byte("export {}"), 0644)

	lang := Detect(dir)
	if lang != "go" {
		t.Errorf("nested node_modules should be skipped, expected go, got %s", lang)
	}
}

func TestIsSkippedDir(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"node_modules", true},
		{".git", true},
		{"__pycache__", true},
		{"src", false},
		{"lib", false},
		{"myproject", false},
		{"", false},
		{"NODE_MODULES", false}, // case-sensitive
		{"Node_Modules", false},
	}
	for _, tt := range tests {
		got := isSkippedDir(tt.name)
		if got != tt.want {
			t.Errorf("isSkippedDir(%q) = %v, want %v", tt.name, got, tt.want)
		}
	}
}
