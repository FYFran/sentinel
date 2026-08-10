// Package language detects programming languages in a directory.
package language

import (
	"os"
	"path/filepath"
	"strings"
)

// ExtensionMap maps file extensions to language names.
var ExtensionMap = map[string]string{
	".js":        "javascript",
	".jsx":       "javascript",
	".mjs":       "javascript",
	".cjs":       "javascript",
	".ts":        "typescript",
	".tsx":       "typescript",
	".py":        "python",
	".go":        "go",
	".java":      "java",
	".rb":        "ruby",
	".php":       "php",
	".rs":        "rust",
	".swift":     "swift",
	".kt":        "kotlin",
	".dart":      "dart",
	".vue":       "javascript",
	".svelte":    "javascript",
	".astro":     "javascript",
}

// Priority list for language selection when multiple languages detected.
var priority = []string{"typescript", "javascript", "python", "go"}

// skippedDirNames lists directory base names to exclude from file traversal.
var skippedDirNames = map[string]bool{
	".git": true, ".svn": true, "node_modules": true, "__pycache__": true,
	"vendor": true, "dist": true, "build": true, ".next": true,
	".nuxt": true, "target": true, ".tox": true, ".venv": true,
	"venv": true, ".pytest_cache": true,
}

// isSkippedDir reports whether a directory should be excluded from traversal.
func isSkippedDir(name string) bool {
	return skippedDirNames[name]
}

// skipWalk is the shared filepath.Walk callback that skips known non-source directories.
// Returns filepath.SkipDir for excluded dirs, nil for other dirs, and records
// file extensions into counts.
func skipWalk(counts map[string]int) filepath.WalkFunc {
	return func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			if isSkippedDir(info.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		// Skip dot-files (e.g. .eslintrc, .babelrc)
		if strings.HasPrefix(info.Name(), ".") {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if lang, ok := ExtensionMap[ext]; ok {
			counts[lang]++
		}
		return nil
	}
}

// Detect scans a directory and returns the primary language.
func Detect(dir string) string {
	counts := make(map[string]int)
	filepath.Walk(dir, skipWalk(counts))

	// Pick highest priority language
	maxCount := 0
	bestLang := ""
	for _, lang := range priority {
		if c := counts[lang]; c > maxCount {
			maxCount = c
			bestLang = lang
		}
	}

	if bestLang == "" {
		// Fallback: any detected language
		for lang, c := range counts {
			if c > maxCount {
				maxCount = c
				bestLang = lang
			}
		}
	}

	if bestLang == "" {
		return "unknown"
	}
	return bestLang
}

// DetectFile detects the language of a single file by its extension.
func DetectFile(filePath string) string {
	ext := strings.ToLower(filepath.Ext(filePath))
	if lang, ok := ExtensionMap[ext]; ok {
		return lang
	}
	return "unknown"
}

// CountFiles counts source files in a directory by language.
// Excludes the same skipped directories as Detect.
func CountFiles(dir string) map[string]int {
	counts := make(map[string]int)
	filepath.Walk(dir, skipWalk(counts))
	return counts
}
