package metrics

import (
	"path/filepath"
	"testing"
)

func TestMeasure_LoadsCorpus(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping: requires external tools for scan")
	}
	corpusRoot := filepath.Join("..", "..", "testdata", "corpus")

	report, err := Measure(corpusRoot)
	if err != nil {
		t.Fatalf("Measure: %v", err)
	}

	if report.CorpusFiles == 0 {
		t.Fatal("corpus is empty")
	}

	t.Logf("Corpus: %d files, %d languages", report.CorpusFiles, len(report.Results))
	t.Logf("\n%s", report.Summary())
	t.Logf("\n%s", report.Matrix())
}

func TestReport_MatrixFormat(t *testing.T) {
	r := &Report{
		CorpusFiles: 2,
		Results: []LanguageResult{
			{
				Language: "javascript",
				Categories: []CategoryResult{
					{Category: "sql-injection", TotalRuleIDs: 2, FoundRuleIDs: 2, Recall: 1.0, Precision: 1.0, F1: 1.0},
					{Category: "xss", TotalRuleIDs: 2, FoundRuleIDs: 1, Recall: 0.5, Precision: 0.5, F1: 0.5},
				},
			},
		},
	}

	matrix := r.Matrix()
	if matrix == "" {
		t.Error("matrix is empty")
	}
	t.Log("\n" + matrix)

	summary := r.Summary()
	if summary == "" {
		t.Error("summary is empty")
	}
	t.Log("\n" + summary)
}

func TestReport_WriteJSON(t *testing.T) {
	r := &Report{
		CorpusFiles: 1,
		Results: []LanguageResult{
			{Language: "python", Categories: []CategoryResult{
				{Category: "sql-injection", TotalRuleIDs: 1, FoundRuleIDs: 1, Recall: 1.0, Precision: 1.0, F1: 1.0},
			}},
		},
	}

	path := filepath.Join(t.TempDir(), "metrics.json")
	if err := r.WriteJSON(path); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	t.Logf("wrote metrics to %s", path)
}
