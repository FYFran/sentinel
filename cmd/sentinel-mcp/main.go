// Package main — Sentinel MCP Server for Cursor/Claude Code integration.
// Implements the Model Context Protocol (2024-11-05) so AI coding assistants can
// invoke sentinel security scans directly within the IDE.
//
// Tool alignment with GuardVibe (https://github.com/goklab/guardvibe):
//   sentinel_scan         ↔ scan_directory / check_project
//   sentinel_scan_file    ↔ scan_file
//   sentinel_scan_secrets ↔ scan_secrets
//   sentinel_score        ↔ security_stats
//   sentinel_explain      ↔ explain_remediation
//   sentinel_export_sarif ↔ export_sarif
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/FYFran/sentinel/internal/ai"
	"github.com/FYFran/sentinel/internal/dedup"
	"github.com/FYFran/sentinel/internal/fix"
	"github.com/FYFran/sentinel/internal/language"
	"github.com/FYFran/sentinel/internal/report"
	"github.com/FYFran/sentinel/internal/runner"
	"github.com/FYFran/sentinel/internal/scan"
	"github.com/FYFran/sentinel/internal/score"
)

// ── MCP JSON-RPC types ──

type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      interface{}     `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpResponse struct {
	JSONRPC string      `json:"jsonrpc"`
	ID      interface{} `json:"id"`
	Result  interface{} `json:"result,omitempty"`
	Error   *mcpError   `json:"error,omitempty"`
}

type mcpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// ── Tool definitions ──

type toolDef struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	InputSchema inputSchema `json:"inputSchema"`
}

type inputSchema struct {
	Type       string              `json:"type"`
	Properties map[string]property `json:"properties"`
	Required   []string            `json:"required,omitempty"`
}

type property struct {
	Type        string `json:"type"`
	Description string `json:"description"`
}

var tools = []toolDef{
	{
		Name:        "sentinel_scan",
		Description: "Run a Sentinel security scan on a project directory. Uses SAST tools (semgrep, bandit, gitleaks) with AI filtering to find real vulnerabilities. Returns score 0-100, list of findings with fix guides, and a summary of passed checks.",
		InputSchema: inputSchema{
			Type: "object",
			Properties: map[string]property{
				"path": {
					Type:        "string",
					Description: "Path to the project directory to scan. Defaults to current working directory.",
				},
				"threshold": {
					Type:        "number",
					Description: "Score threshold for pass/fail. Default 80. CI mode exits 0 if score >= threshold.",
				},
			},
		},
	},
	{
		Name:        "sentinel_scan_file",
		Description: "Scan a single file for security issues. Useful for post-edit hooks or reviewing AI-generated code snippets. Returns findings with fix guides.",
		InputSchema: inputSchema{
			Type: "object",
			Properties: map[string]property{
				"file": {
					Type:        "string",
					Description: "Path to the file to scan.",
				},
			},
			Required: []string{"file"},
		},
	},
	{
		Name:        "sentinel_scan_secrets",
		Description: "Scan for hardcoded secrets (API keys, tokens, passwords) using gitleaks. Returns secrets with severity classification and masked values.",
		InputSchema: inputSchema{
			Type: "object",
			Properties: map[string]property{
				"path": {
					Type:        "string",
					Description: "Path to the project directory or file to scan. Defaults to current working directory.",
				},
				"include_history": {
					Type:        "boolean",
					Description: "Also scan git history for secrets (slower but finds removed secrets that need rotation).",
				},
			},
		},
	},
	{
		Name:        "sentinel_score",
		Description: "Get the security score and trend for a project without running a full scan. Returns the last scan result from cache.",
		InputSchema: inputSchema{
			Type: "object",
			Properties: map[string]property{
				"path": {
					Type:        "string",
					Description: "Path to the project directory.",
				},
			},
		},
	},
	{
		Name:        "sentinel_explain",
		Description: "Get a detailed explanation and fix guide for a specific security finding. Includes what the issue means, consequences, step-by-step fix instructions, difficulty estimate, and a paste-ready AI prompt.",
		InputSchema: inputSchema{
			Type: "object",
			Properties: map[string]property{
				"finding_id": {
					Type:        "string",
					Description: "The finding ID (e.g., 'bandit-B108-file.py-6'). Get this from sentinel_scan output.",
				},
				"path": {
					Type:        "string",
					Description: "Path to the project directory (to look up cached results).",
				},
			},
			Required: []string{"finding_id"},
		},
	},
	{
		Name:        "sentinel_export_sarif",
		Description: "Export the last scan result as SARIF v2.1.0 JSON for GitHub/GitLab/Azure DevOps code scanning integration.",
		InputSchema: inputSchema{
			Type: "object",
			Properties: map[string]property{
				"path": {
					Type:        "string",
					Description: "Path to the project directory. Defaults to current working directory.",
				},
			},
		},
	},
}

// ── Main loop ──

func main() {
	decoder := json.NewDecoder(os.Stdin)
	encoder := json.NewEncoder(os.Stdout)

	for {
		var req mcpRequest
		if err := decoder.Decode(&req); err != nil {
			break // EOF or malformed — exit gracefully
		}

		switch req.Method {
		case "initialize":
			writeResponse(encoder, req.ID, map[string]interface{}{
				"protocolVersion": "2024-11-05",
				"serverInfo": map[string]string{
					"name":    "sentinel-mcp",
					"version": report.Version,
				},
				"capabilities": map[string]interface{}{
					"tools": map[string]bool{},
				},
			})

		case "tools/list":
			writeResponse(encoder, req.ID, map[string]interface{}{
				"tools": tools,
			})

		case "tools/call":
			var params struct {
				Name      string                 `json:"name"`
				Arguments map[string]interface{} `json:"arguments"`
			}
			json.Unmarshal(req.Params, &params)
			result := handleToolCall(params.Name, params.Arguments)
			writeResponse(encoder, req.ID, map[string]interface{}{
				"content": []map[string]interface{}{
					{
						"type": "text",
						"text": result,
					},
				},
			})

		case "notifications/initialized":
			// No response needed for notifications

		default:
			writeError(encoder, req.ID, -32601, fmt.Sprintf("unknown method: %s", req.Method))
		}
	}
}

// ── Tool dispatcher ──

func handleToolCall(name string, args map[string]interface{}) string {
	switch name {
	case "sentinel_scan":
		return handleScan(args)
	case "sentinel_scan_file":
		return handleScanFile(args)
	case "sentinel_scan_secrets":
		return handleScanSecrets(args)
	case "sentinel_score":
		return handleScore(args)
	case "sentinel_explain":
		return handleExplain(args)
	case "sentinel_export_sarif":
		return handleExportSARIF(args)
	default:
		return fmt.Sprintf("unknown tool: %s", name)
	}
}

// ── Tool handlers ──

func handleScan(args map[string]interface{}) string {
	path := getPath(args)
	threshold := 80.0
	if t, ok := args["threshold"].(float64); ok && t > 0 {
		threshold = t
	}

	result := scan.Run(path)
	saveLastResult(result) // cache for sentinel_score / sentinel_explain

	data, _ := json.MarshalIndent(result, "", "  ")
	summary := formatScanSummary(result, int(threshold))
	return fmt.Sprintf("%s\n\n```json\n%s\n```", summary, string(data))
}

func handleScanFile(args map[string]interface{}) string {
	filePath := ""
	if f, ok := args["file"].(string); ok {
		filePath = f
	}
	if filePath == "" {
		return "Error: 'file' parameter is required."
	}

	// Create temp directory with the file to reuse scan pipeline
	absPath, err := filepath.Abs(filePath)
	if err != nil {
		return fmt.Sprintf("Error resolving path: %v", err)
	}
	if _, err := os.Stat(absPath); os.IsNotExist(err) {
		return fmt.Sprintf("Error: file not found: %s", absPath)
	}

	// For single file, run tools directly
	lang := language.Detect(filepath.Dir(absPath))
	langFile := language.DetectFile(absPath)
	if langFile != "" && langFile != "unknown" {
		lang = langFile
	}

	var findings []report.Finding

	// Run relevant scanners per language
	switch lang {
	case "python", "py":
		if f, err := runner.RunBandit(filepath.Dir(absPath)); err == nil && f != nil {
			// Filter findings to this file only
			for _, ff := range f {
				if strings.HasSuffix(ff.FilePath, filepath.Base(absPath)) ||
					strings.HasPrefix(ff.FilePath, filepath.Base(absPath)) {
					findings = append(findings, ff)
				}
			}
		}
		if f, err := runner.RunSemgrepPython(filepath.Dir(absPath)); err == nil && f != nil {
			for _, ff := range f {
				if matchesFile(ff.FilePath, absPath) {
					findings = append(findings, ff)
				}
			}
		}
	case "javascript", "typescript", "js", "ts":
		if f, err := runner.RunSemgrepJS(filepath.Dir(absPath)); err == nil && f != nil {
			for _, ff := range f {
				if matchesFile(ff.FilePath, absPath) {
					findings = append(findings, ff)
				}
			}
		}
	}

	// Always run gitleaks
	if f, err := runner.RunGitleaks(filepath.Dir(absPath)); err == nil && f != nil {
		for _, ff := range f {
			if matchesFile(ff.FilePath, absPath) {
				findings = append(findings, ff)
			}
		}
	}

	// Dedup + AI filter
	deduped := dedup.ThreeLayerDedup(findings)
	visible, suppressed := ai.Filter(deduped)
	visible = fix.ApplyAll(visible)

	scanScore := score.Calculate(visible)
	pathBase := filepath.Base(absPath)

	data, _ := json.MarshalIndent(map[string]interface{}{
		"file":          absPath,
		"language":      lang,
		"score":         scanScore,
		"findings":      visible,
		"suppressed":    len(suppressed),
		"total_findings": len(deduped),
	}, "", "  ")

	return fmt.Sprintf("## Sentinel Scan: `%s`\n\n**Score:** %d/100\n**Language:** %s\n**Findings:** %d (raw: %d, suppressed: %d)\n\n```json\n%s\n```",
		pathBase, scanScore, lang, len(visible), len(deduped), len(suppressed), string(data))
}

func handleScanSecrets(args map[string]interface{}) string {
	path := getPath(args)
	includeHistory := false
	if h, ok := args["include_history"].(bool); ok {
		includeHistory = h
	}

	// Run gitleaks directly (bypass git-repo check — user explicitly asked for secrets)
	findings, err := runner.RunGitleaksForce(path)
	if err != nil && len(findings) == 0 {
		return fmt.Sprintf("## Sentinel Secrets Scan\n\n**Tool error:** %v", err)
	}
	if findings == nil {
		return "## Sentinel Secrets Scan\n\nGitleaks not installed. Install from https://github.com/gitleaks/gitleaks"
	}
	if len(findings) == 0 {
		return fmt.Sprintf("## Sentinel Secrets Scan: `%s`\n\n✅ No secrets detected.", path)
	}

	// Classify by severity
	var critical, high, medium, low int
	for _, f := range findings {
		switch f.Severity {
		case report.SevCritical:
			critical++
		case report.SevHigh:
			high++
		case report.SevMedium:
			medium++
		case report.SevLow:
			low++
		}
	}

	historyNote := ""
	if includeHistory {
		historyNote = "\n\n⚠️ Git history scan not implemented in this version. Only working-tree secrets are detected."
	}

	data, _ := json.MarshalIndent(findings, "", "  ")
	return fmt.Sprintf("## Sentinel Secrets Scan: `%s`\n\n**Total:** %d secrets\n- 🚨 Critical: %d\n- 🔴 High: %d\n- 🟡 Medium: %d\n- ⚪ Low: %d\n%s\n\n```json\n%s\n```",
		path, len(findings), critical, high, medium, low, historyNote, string(data))
}

func handleScore(args map[string]interface{}) string {
	path := getPath(args)
	prev := loadLastResult()
	if prev == nil {
		return fmt.Sprintf("No previous scan found for `%s`. Run sentinel_scan first.", path)
	}

	trendInfo := ""
	trend := report.LoadTrend(path)
	if trend != nil && len(trend.Points) >= 2 {
		n := len(trend.Points)
		curr := trend.Points[n-1]
		prevP := trend.Points[n-2]
		if curr.Score > prevP.Score {
			trendInfo = fmt.Sprintf("\n**Trend:** 📈 Improved (%d → %d)", prevP.Score, curr.Score)
		} else if curr.Score < prevP.Score {
			trendInfo = fmt.Sprintf("\n**Trend:** 📉 Declined (%d → %d)", prevP.Score, curr.Score)
		} else {
			trendInfo = fmt.Sprintf("\n**Trend:** ➡️ Unchanged (%d)", curr.Score)
		}
	}

	return fmt.Sprintf("## Sentinel Score: `%s`\n\n**Score:** %d/100\n**Language:** %s\n**Findings:** %d\n**Files:** %d\n**Last Scan:** %dms ago%s",
		path, prev.Score, prev.Language, len(prev.Findings), prev.ScannedFiles, prev.DurationMs, trendInfo)
}

func handleExplain(args map[string]interface{}) string {
	findingID := ""
	if id, ok := args["finding_id"].(string); ok {
		findingID = id
	}
	if findingID == "" {
		return "Error: 'finding_id' parameter is required."
	}

	// Search for the finding in last scan result
	prev := loadLastResult()
	if prev == nil {
		return fmt.Sprintf("No cached scan found. Run sentinel_scan first, then reference the finding ID.")
	}

	var target *report.Finding
	for _, f := range prev.Findings {
		if f.ID == findingID {
			target = &f
			break
		}
	}
	// Also check suppressed findings
	if target == nil {
		for i := range prev.Suppressed {
			if prev.Suppressed[i].ID == findingID {
				target = &prev.Suppressed[i]
				break
			}
		}
	}

	if target == nil {
		return fmt.Sprintf("Finding `%s` not found in last scan of `%s`. Available IDs: %s",
			findingID, prev.Target, listFindingIDs(prev))
	}

	// Generate detailed explanation
	guide := target.FixGuide
	if guide == nil {
		guide = fix.Lookup(target.Category)
	}

	var detail strings.Builder
	detail.WriteString(fmt.Sprintf("## Finding: %s\n\n", target.Title))
	detail.WriteString(fmt.Sprintf("| Property | Value |\n|----------|-------|\n"))
	detail.WriteString(fmt.Sprintf("| **ID** | `%s` |\n", target.ID))
	detail.WriteString(fmt.Sprintf("| **Severity** | %s |\n", target.Severity))
	detail.WriteString(fmt.Sprintf("| **Tool** | %s |\n", target.Tool))
	detail.WriteString(fmt.Sprintf("| **Category** | %s |\n", target.Category))
	detail.WriteString(fmt.Sprintf("| **CWE** | %s |\n", target.CWE))
	detail.WriteString(fmt.Sprintf("| **File** | `%s:%d` |\n", target.FilePath, target.LineNumber))
	detail.WriteString(fmt.Sprintf("| **AI Verdict** | %s (%.0f%% confidence) |\n", target.AIVerdict, target.AIConfidence*100))

	if guide != nil {
		detail.WriteString(fmt.Sprintf("\n### What It Means\n%s\n", guide.WhatItMeans))
		detail.WriteString(fmt.Sprintf("\n### Consequence\n%s\n", guide.Consequence))
		detail.WriteString(fmt.Sprintf("\n### How to Fix\n%s\n", guide.HowToFix))
		if guide.FixCode != "" {
			detail.WriteString(fmt.Sprintf("\n### Fix Code\n```\n%s\n```\n", guide.FixCode))
		}
		detail.WriteString(fmt.Sprintf("\n| Difficulty | Time |\n|------------|------|\n| %s | %s |\n", guide.Difficulty, guide.TimeEstimate))
		if guide.AIPrompt != "" {
			detail.WriteString(fmt.Sprintf("\n### AI Fix Prompt\n```\n%s\n```\n", guide.AIPrompt))
		}
	}

	return detail.String()
}

func handleExportSARIF(args map[string]interface{}) string {
	path := getPath(args)
	prev := loadLastResult()
	if prev == nil {
		// Run a scan first
		prev = scan.Run(path)
		saveLastResult(prev)
	}

	sarif := convertToSARIF(prev)
	data, _ := json.MarshalIndent(sarif, "", "  ")
	return fmt.Sprintf("```json\n%s\n```", string(data))
}

// ── Helpers ──

func getPath(args map[string]interface{}) string {
	if p, ok := args["path"].(string); ok && p != "" {
		return p
	}
	return "."
}

func formatScanSummary(result *report.ScanResult, threshold int) string {
	icon := "🟢"
	status := "pass"
	if result.Score < threshold {
		icon = "🔴"
		status = "fail"
	}
	return fmt.Sprintf("## Sentinel Scan: `%s`\n\n**Score:** %s %d/100 (threshold: %d — %s)\n**Language:** %s\n**Findings:** %d (suppressed: %d)\n**Files:** %d\n**Duration:** %dms",
		result.Target, icon, result.Score, threshold, status,
		result.Language, len(result.Findings), len(result.Suppressed),
		result.ScannedFiles, result.DurationMs)
}

func matchesFile(findingPath, targetPath string) bool {
	targetBase := filepath.Base(targetPath)
	return strings.Contains(findingPath, targetBase) ||
		strings.HasSuffix(findingPath, targetBase) ||
		strings.HasPrefix(findingPath, targetBase)
}

func listFindingIDs(result *report.ScanResult) string {
	var ids []string
	for _, f := range result.Findings {
		ids = append(ids, f.ID)
	}
	for _, f := range result.Suppressed {
		ids = append(ids, f.ID)
	}
	if len(ids) == 0 {
		return "(none)"
	}
	if len(ids) > 10 {
		ids = append(ids[:10], fmt.Sprintf("... and %d more", len(ids)-10))
	}
	return strings.Join(ids, ", ")
}

func saveLastResult(result *report.ScanResult) {
	cacheDir, err := os.UserCacheDir()
	if err != nil {
		return
	}
	dir := filepath.Join(cacheDir, "sentinel")
	os.MkdirAll(dir, 0755)
	data, _ := json.Marshal(result)
	os.WriteFile(filepath.Join(dir, "last_scan.json"), data, 0644)
}

func loadLastResult() *report.ScanResult {
	cacheDir, err := os.UserCacheDir()
	if err != nil {
		return nil
	}
	data, err := os.ReadFile(filepath.Join(cacheDir, "sentinel", "last_scan.json"))
	if err != nil {
		return nil
	}
	var r report.ScanResult
	if err := json.Unmarshal(data, &r); err != nil {
		return nil
	}
	return &r
}

// SARIF v2.1.0 output format
type sarifLog struct {
	Version string   `json:"version"`
	Schema  string   `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type sarifResult struct {
	RuleID    string         `json:"ruleId"`
	Level     string         `json:"level"`
	Message   sarifMessage   `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

func convertToSARIF(result *report.ScanResult) sarifLog {
	var results []sarifResult
	for _, f := range result.Findings {
		level := "warning"
		switch f.Severity {
		case report.SevCritical, report.SevHigh:
			level = "error"
		case report.SevMedium:
			level = "warning"
		case report.SevLow:
			level = "note"
		default:
			level = "none"
		}
		results = append(results, sarifResult{
			RuleID: f.Tool + "-" + strings.ReplaceAll(f.Category, " ", "-"),
			Level:  level,
			Message: sarifMessage{Text: f.Title + ": " + f.Message},
			Locations: []sarifLocation{{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: f.FilePath},
					Region:           sarifRegion{StartLine: f.LineNumber},
				},
			}},
		})
	}

	return sarifLog{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs: []sarifRun{{
			Tool:    sarifTool{Driver: sarifDriver{Name: "sentinel", Version: report.Version}},
			Results: results,
		}},
	}
}

func writeResponse(encoder *json.Encoder, id interface{}, result interface{}) {
	encoder.Encode(mcpResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result:  result,
	})
}

func writeError(encoder *json.Encoder, id interface{}, code int, msg string) {
	encoder.Encode(mcpResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &mcpError{Code: code, Message: msg},
	})
}
