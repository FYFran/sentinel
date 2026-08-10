// Package report defines the Finding type and scan result structures
// shared across all Sentinel components.
package report

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// Severity is a severity level string.
type Severity string

const (
	SevCritical Severity = "CRITICAL"
	SevHigh     Severity = "HIGH"
	SevMedium   Severity = "MEDIUM"
	SevLow      Severity = "LOW"
	SevInfo     Severity = "INFO"
)

// Confidence tier for a finding.
type Confidence string

const (
	ConfidenceConfirmed  Confidence = "confirmed"
	ConfidenceNeedsReview Confidence = "needs_review"
)

// Finding is a single security finding.
type Finding struct {
	// Core fields
	ID         string     `json:"id"`
	Tool       string     `json:"tool"`
	Severity   Severity   `json:"severity"`
	Category   string     `json:"category"`
	Title      string     `json:"title"`
	CWE        string     `json:"cwe,omitempty"`
	FilePath   string     `json:"file_path"`
	LineNumber int        `json:"line_number"`
	CodeSnippet string    `json:"code_snippet,omitempty"`
	Description string    `json:"description,omitempty"`
	Message    string     `json:"message,omitempty"`

	// Legacy display fields
	File string `json:"file,omitempty"`
	Line string `json:"line,omitempty"`
	Code string `json:"code,omitempty"`

	// AI enrichment
	AIConfidence    float64    `json:"ai_confidence,omitempty"`
	AIRawConfidence float64    `json:"ai_raw_confidence,omitempty"`
	AIVerdict       string     `json:"ai_verdict,omitempty"`
	Confidence      Confidence `json:"confidence"`

	// Sentinel-specific
	FixGuide     *FixGuide   `json:"fix_guide,omitempty"`
	RiskScore    int         `json:"risk_score,omitempty"` // 0-100 per-finding risk
}

// FixGuide is a human-readable fix guide for a finding.
type FixGuide struct {
	WhatItMeans  string `json:"what_it_means"`  // plain language explanation
	Consequence  string `json:"consequence"`    // what happens if not fixed
	HowToFix     string `json:"how_to_fix"`     // step-by-step instructions
	FixCode      string `json:"fix_code"`       // copy-paste fix code (for humans)
	Difficulty   string `json:"difficulty"`     // "简单" | "中等" | "困难"
	TimeEstimate string `json:"time_estimate"`  // "约15分钟"
	AIPrompt     string `json:"ai_prompt,omitempty"` // paste-ready AI fix prompt snippet
}

// ScanResult holds the complete result of one scan run.
type ScanResult struct {
	Target     string    `json:"target"`
	Language   string    `json:"language"`
	Score      int       `json:"score"` // 0-100
	Findings   []Finding `json:"findings"`
	Suppressed []Finding `json:"suppressed,omitempty"`
	ScannedFiles int    `json:"scanned_files"`
	DurationMs   int64  `json:"duration_ms"`
}

// Version is the current Sentinel version.
const Version = "0.1.0"

// WriteJSON writes findings as JSON.
func WriteJSON(result *ScanResult, outputFile string) error {
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	if outputFile != "" {
		return os.WriteFile(outputFile, data, 0644)
	}
	fmt.Println(string(data))
	return nil
}

// WriteMarkdown writes findings as markdown.
func WriteMarkdown(result *ScanResult, outputFile string) error {
	var b strings.Builder
	b.WriteString("# Sentinel Scan Report\n\n")
	b.WriteString(fmt.Sprintf("**Target:** `%s`\n\n", result.Target))
	b.WriteString(fmt.Sprintf("**Language:** %s\n\n", result.Language))
	b.WriteString(fmt.Sprintf("**Score:** %d/100\n\n", result.Score))
	b.WriteString(fmt.Sprintf("**Findings:** %d\n\n", len(result.Findings)))
	b.WriteString("| Severity | Tool | CWE | File | Message |\n")
	b.WriteString("|----------|------|-----|------|--------|\n")
	for _, f := range result.Findings {
		b.WriteString(fmt.Sprintf("| %s | %s | %s | %s:%d | %s |\n",
			f.Severity, f.Tool, f.CWE, f.FilePath, f.LineNumber, f.Message))
	}
	out := b.String()
	if outputFile != "" {
		return os.WriteFile(outputFile, []byte(out), 0644)
	}
	fmt.Print(out)
	return nil
}
