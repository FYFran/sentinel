// Package corpus provides a ground-truth annotated vulnerability corpus
// for automated SAST accuracy verification.
//
// Annotation format (in source code comments):
//
//	// sentinel-ruleid: <category>    — this line SHOULD trigger a finding
//	// sentinel-ok: <category>        — this line should NOT trigger a finding
//
// The corpus_test uses these annotations to verify scanner detection.
package corpus

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Annotation marks a specific line as expected-vulnerable or expected-safe.
type Annotation struct {
	Line     int    // 1-based line number
	Category string // e.g. "sql-injection", "xss", "hardcoded-secret"
	Type     string // "ruleid" or "ok"
	CWE      string // optional, e.g. "CWE-89"
	Severity string // optional, e.g. "CRITICAL"
	Language string // detected from file extension
}

// Entry represents one annotated test file in the corpus.
type Entry struct {
	Path        string       // relative path from corpus root
	AbsolutePath string      // absolute path on disk
	Language    string       // detected language
	Annotations []Annotation // all annotations in this file
}

// ruleidRegex matches: sentinel-ruleid: <category>
var ruleidRegex = regexp.MustCompile(`sentinel-ruleid:\s*(\S+)`)

// okRegex matches: sentinel-ok: <category>
var okRegex = regexp.MustCompile(`sentinel-ok:\s*(\S+)`)

// cweRegex matches optional: cwe: CWE-xxx
var cweRegex = regexp.MustCompile(`cwe:\s*(CWE-\d+)`)

// sevRegex matches optional: severity: CRITICAL|HIGH|MEDIUM|LOW
var sevRegex = regexp.MustCompile(`severity:\s*(CRITICAL|HIGH|MEDIUM|LOW)`)

// DetectLanguage maps file extension to language name.
func DetectLanguage(path string) string {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".js", ".jsx", ".mjs", ".cjs":
		return "javascript"
	case ".ts", ".tsx":
		return "typescript"
	case ".py":
		return "python"
	case ".java":
		return "java"
	case ".go":
		return "go"
	case ".rs":
		return "rust"
	case ".c", ".h":
		return "c"
	case ".cpp", ".cxx", ".cc", ".hpp":
		return "cpp"
	case ".rb":
		return "ruby"
	case ".php":
		return "php"
	default:
		return "unknown"
	}
}

// LoadCorpus walks a directory tree and parses all annotated source files.
func LoadCorpus(root string) ([]Entry, error) {
	var entries []Entry
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		lang := DetectLanguage(path)
		if lang == "unknown" {
			return nil
		}

		annotations, parseErr := ParseAnnotations(path)
		if parseErr != nil {
			return fmt.Errorf("%s: %w", path, parseErr)
		}
		if len(annotations) == 0 {
			return nil // not an annotated test file
		}

		abs, _ := filepath.Abs(path)
		rel, _ := filepath.Rel(root, path)
		entries = append(entries, Entry{
			Path:         rel,
			AbsolutePath: abs,
			Language:     lang,
			Annotations:  annotations,
		})
		return nil
	})
	return entries, err
}

// ParseAnnotations reads a source file and extracts sentinel annotations.
func ParseAnnotations(path string) ([]Annotation, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	lang := DetectLanguage(path)
	var annotations []Annotation
	scanner := bufio.NewScanner(f)
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)

		// Check for single-line comment annotations
		if !isComment(trimmed, lang) {
			continue
		}

		// Check for ruleid
		if m := ruleidRegex.FindStringSubmatch(trimmed); m != nil {
			a := Annotation{
				Line:     lineNum + 1, // annotation is on the comment line, vuln is on next line
				Category: m[1],
				Type:     "ruleid",
			}
			// Optional CWE and severity on same comment line
			if c := cweRegex.FindStringSubmatch(trimmed); c != nil {
				a.CWE = c[1]
			}
			if s := sevRegex.FindStringSubmatch(trimmed); s != nil {
				a.Severity = s[1]
			}
			a.Language = lang
			annotations = append(annotations, a)
		}

		// Check for ok
		if m := okRegex.FindStringSubmatch(trimmed); m != nil {
			a := Annotation{
				Line:     lineNum + 1, // annotation is on the comment line, safe code is on next line
				Category: m[1],
				Type:     "ok",
				Language: lang,
			}
			annotations = append(annotations, a)
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return annotations, nil
}

// isComment checks if a line is a comment in the given language.
func isComment(line, lang string) bool {
	switch lang {
	case "javascript", "typescript", "java", "go", "rust", "cpp", "c", "php":
		return strings.HasPrefix(line, "//")
	case "python", "ruby":
		return strings.HasPrefix(line, "#")
	default:
		return strings.HasPrefix(line, "//") || strings.HasPrefix(line, "#")
	}
}

// Stats holds aggregated corpus statistics.
type Stats struct {
	TotalFiles       int
	TotalRuleIDs     int
	TotalOKs         int
	ByCategory       map[string]int // category → ruleid count
	ByLanguage       map[string]int // language → file count
}

// ComputeStats computes corpus statistics from loaded entries.
func ComputeStats(entries []Entry) Stats {
	s := Stats{
		ByCategory: make(map[string]int),
		ByLanguage: make(map[string]int),
	}
	for _, e := range entries {
		s.TotalFiles++
		s.ByLanguage[e.Language]++
		for _, a := range e.Annotations {
			if a.Type == "ruleid" {
				s.TotalRuleIDs++
				s.ByCategory[a.Category]++
			} else {
				s.TotalOKs++
			}
		}
	}
	return s
}

// LanguageForCategory returns the languages that have test fixtures for a category.
func LanguageForCategory(entries []Entry, category string) []string {
	seen := make(map[string]bool)
	for _, e := range entries {
		for _, a := range e.Annotations {
			if a.Category == category && a.Type == "ruleid" {
				seen[e.Language] = true
			}
		}
	}
	var langs []string
	for l := range seen {
		langs = append(langs, l)
	}
	return langs
}

// Categories returns all unique categories in the corpus.
func Categories(entries []Entry) []string {
	seen := make(map[string]bool)
	for _, e := range entries {
		for _, a := range e.Annotations {
			seen[a.Category] = true
		}
	}
	var cats []string
	for c := range seen {
		cats = append(cats, c)
	}
	return cats
}
