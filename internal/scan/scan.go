// Package scan orchestrates the full Sentinel scan pipeline.
package scan

import (
	"fmt"
	"os"
	"time"

	"github.com/FYFran/sentinel/internal/ai"
	"github.com/FYFran/sentinel/internal/dedup"
	"github.com/FYFran/sentinel/internal/fix"
	"github.com/FYFran/sentinel/internal/language"
	"github.com/FYFran/sentinel/internal/report"
	"github.com/FYFran/sentinel/internal/runner"
	"github.com/FYFran/sentinel/internal/score"
)

// Run executes a full security scan on the target directory.
func Run(target string) *report.ScanResult {
	start := time.Now()

	result := &report.ScanResult{
		Target: target,
	}

	// Step 1: Detect language
	lang := language.Detect(target)
	result.Language = lang
	fmt.Fprintf(os.Stderr, "[sentinel] detected language: %s\n", lang)

	// Step 2: Count files
	fileCounts := language.CountFiles(target)
	totalFiles := 0
	for _, c := range fileCounts {
		totalFiles += c
	}
	result.ScannedFiles = totalFiles
	fmt.Fprintf(os.Stderr, "[sentinel] %d source files found\n", totalFiles)

	// Step 3: Run scanners
	runners := runner.All(lang)
	var allFindings []report.Finding

	for _, r := range runners {
		findings, err := r.Run(target)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[sentinel] %s: error — %v\n", r.Name, err)
			continue
		}
		if findings == nil {
			fmt.Fprintf(os.Stderr, "[sentinel] %s: not installed, skipped\n", r.Name)
			continue
		}
		if len(findings) == 0 {
			fmt.Fprintf(os.Stderr, "[sentinel] %s: 0 findings\n", r.Name)
		} else {
			fmt.Fprintf(os.Stderr, "[sentinel] %s: %d findings\n", r.Name, len(findings))
		}
		allFindings = append(allFindings, findings...)
	}

	fmt.Fprintf(os.Stderr, "[sentinel] total raw findings: %d\n", len(allFindings))

	// Step 4: Dedup
	deduped := dedup.ThreeLayerDedup(allFindings)
	fmt.Fprintf(os.Stderr, "[sentinel] after dedup: %d findings\n", len(deduped))

	// Step 5: AI filter (heuristic for MVP)
	visible, suppressed := ai.Filter(deduped)
	if visible == nil {
		visible = []report.Finding{}
	}
	if suppressed == nil {
		suppressed = []report.Finding{}
	}
	result.Findings = visible
	result.Suppressed = suppressed
	fmt.Fprintf(os.Stderr, "[sentinel] after filter: %d visible, %d suppressed\n",
		len(visible), len(suppressed))

	// Step 5.5: Generate fix guides
	result.Findings = fix.ApplyAll(result.Findings)
	fmt.Fprintf(os.Stderr, "[sentinel] fix guides attached to %d findings\n", len(result.Findings))

	// Step 6: Score
	result.Score = score.Calculate(visible)

	result.DurationMs = time.Since(start).Milliseconds()

	// Save trend history
	report.SaveTrend(result)

	return result
}
