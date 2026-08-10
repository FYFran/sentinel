// Package metrics provides precision/recall measurement against the ground-truth corpus.
package metrics

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/FYFran/sentinel/internal/corpus"
	"github.com/FYFran/sentinel/internal/report"
	"github.com/FYFran/sentinel/internal/scan"
)

// ── Types ──

// CategoryResult holds precision/recall for one CWE category.
type CategoryResult struct {
	Category     string  `json:"category"`
	TotalRuleIDs int     `json:"total_ruleids"`
	FoundRuleIDs int     `json:"found_ruleids"`
	TotalOKs     int     `json:"total_oks"`
	FalseOnOKs   int     `json:"false_on_oks"`
	Recall       float64 `json:"recall"`
	Precision    float64 `json:"precision"`
	F1           float64 `json:"f1"`
}

// LanguageResult holds per-category results for one language.
type LanguageResult struct {
	Language   string           `json:"language"`
	Categories []CategoryResult `json:"categories"`
}

// Report is the top-level metrics report.
type Report struct {
	CorpusFiles int              `json:"corpus_files"`
	Results     []LanguageResult `json:"results"`
}

// ── Measurement ──

// Measure runs accuracy measurement against all annotated corpus files.
// Each file is scanned individually; annotations are checked against findings.
func Measure(corpusRoot string) (*Report, error) {
	entries, err := corpus.LoadCorpus(corpusRoot)
	if err != nil {
		return nil, fmt.Errorf("load corpus: %w", err)
	}

	r := &Report{CorpusFiles: len(entries)}

	byLang := make(map[string][]corpus.Entry)
	for _, e := range entries {
		byLang[e.Language] = append(byLang[e.Language], e)
	}

	for lang, langEntries := range byLang {
		lr := measureLanguage(lang, langEntries)
		r.Results = append(r.Results, lr)
	}

	return r, nil
}

func measureLanguage(lang string, entries []corpus.Entry) LanguageResult {
	lr := LanguageResult{Language: lang}

	// Per-file scan results
	fileFindings := make(map[string][]report.Finding)
	for _, e := range entries {
		// Scan the file's directory (each file is a mini-project)
		dir := dirOf(e.AbsolutePath)
		if _, ok := fileFindings[dir]; !ok {
			result := scan.Run(dir)
			fileFindings[dir] = result.Findings
		}
	}

	// Aggregate by category
	byCat := make(map[string]*CategoryResult)
	for _, e := range entries {
		findings := fileFindings[dirOf(e.AbsolutePath)]
		foundCats := make(map[string]bool)
		for _, f := range findings {
			foundCats[f.Category] = true
		}

		for _, a := range e.Annotations {
			if _, ok := byCat[a.Category]; !ok {
				byCat[a.Category] = &CategoryResult{Category: a.Category}
			}
			cr := byCat[a.Category]
			if a.Type == "ruleid" {
				cr.TotalRuleIDs++
				if foundCats[a.Category] {
					cr.FoundRuleIDs++
				}
			} else {
				cr.TotalOKs++
				if foundCats[a.Category] {
					cr.FalseOnOKs++
				}
			}
		}
	}

	for _, cr := range byCat {
		if cr.TotalRuleIDs > 0 {
			cr.Recall = float64(cr.FoundRuleIDs) / float64(cr.TotalRuleIDs)
		}
		denom := cr.FoundRuleIDs + cr.FalseOnOKs
		if denom > 0 {
			cr.Precision = float64(cr.FoundRuleIDs) / float64(denom)
		} else {
			cr.Precision = 1.0 // nothing flagged on safe code = perfect precision
		}
		if cr.Precision+cr.Recall > 0 {
			cr.F1 = 2 * cr.Precision * cr.Recall / (cr.Precision + cr.Recall)
		}
		lr.Categories = append(lr.Categories, *cr)
	}

	return lr
}

func dirOf(path string) string {
	// Get the directory containing the file
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' || path[i] == '\\' {
			return path[:i]
		}
	}
	return path
}

// ── Output ──

// WriteJSON writes the report as JSON.
func (r *Report) WriteJSON(path string) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	if path == "" {
		fmt.Println(string(data))
		return nil
	}
	return os.WriteFile(path, data, 0644)
}

// Matrix returns a human-readable precision/recall matrix.
func (r *Report) Matrix() string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("Corpus: %d files\n\n", r.CorpusFiles))

	// Collect all categories
	catSet := make(map[string]bool)
	for _, lr := range r.Results {
		for _, cr := range lr.Categories {
			catSet[cr.Category] = true
		}
	}

	// Collect all languages (sorted)
	langs := make([]string, len(r.Results))
	for i, lr := range r.Results {
		langs[i] = lr.Language
	}

	// Header
	b.WriteString(fmt.Sprintf("%-24s", "Category"))
	for _, lang := range langs {
		b.WriteString(fmt.Sprintf(" %-12s", lang))
	}
	b.WriteString("\n")
	b.WriteString(strings.Repeat("-", 24+13*len(langs)))
	b.WriteString("\n")

	// Rows
	for cat := range catSet {
		b.WriteString(fmt.Sprintf("%-24s", cat))
		for _, lr := range r.Results {
			found := false
			for _, cr := range lr.Categories {
				if cr.Category == cat {
					found = true
					if cr.TotalRuleIDs == 0 {
						b.WriteString(fmt.Sprintf(" %-12s", "—"))
					} else {
						symbol := "✓"
						if cr.Recall < 0.9 {
							symbol = "⚠"
						}
						if cr.Recall == 0 {
							symbol = "✗"
						}
						b.WriteString(fmt.Sprintf(" %s R:%.0f%%     ", symbol, cr.Recall*100))
					}
				}
			}
			if !found {
				b.WriteString(fmt.Sprintf(" %-12s", "—"))
			}
		}
		b.WriteString("\n")
	}

	return b.String()
}

// Summary returns key aggregate statistics.
func (r *Report) Summary() string {
	var totalRuleIDs, foundRuleIDs, totalOKs, falseOnOKs int
	for _, lr := range r.Results {
		for _, cr := range lr.Categories {
			totalRuleIDs += cr.TotalRuleIDs
			foundRuleIDs += cr.FoundRuleIDs
			totalOKs += cr.TotalOKs
			falseOnOKs += cr.FalseOnOKs
		}
	}

	var b strings.Builder
	b.WriteString(fmt.Sprintf("Total corpus files: %d\n", r.CorpusFiles))
	b.WriteString(fmt.Sprintf("Languages covered: %d\n", len(r.Results)))
	b.WriteString(fmt.Sprintf("Total ruleid annotations: %d\n", totalRuleIDs))
	b.WriteString(fmt.Sprintf("Total ok annotations: %d\n", totalOKs))

	recall := 0.0
	if totalRuleIDs > 0 {
		recall = float64(foundRuleIDs) / float64(totalRuleIDs)
	}
	precision := 0.0
	if foundRuleIDs+falseOnOKs > 0 {
		precision = float64(foundRuleIDs) / float64(foundRuleIDs+falseOnOKs)
	}
	f1 := 0.0
	if precision+recall > 0 {
		f1 = 2 * precision * recall / (precision + recall)
	}

	b.WriteString(fmt.Sprintf("\nAggregate recall: %.1f%% (%d/%d)\n", recall*100, foundRuleIDs, totalRuleIDs))
	b.WriteString(fmt.Sprintf("Aggregate precision: %.1f%%\n", precision*100))
	b.WriteString(fmt.Sprintf("Aggregate F1: %.3f\n", f1))

	return b.String()
}
