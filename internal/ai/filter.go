// Package ai provides AI-powered noise filtering for security findings.
// Uses DeepSeek Flash for fast, cheap LLM triage on SAST findings.
// Falls back to heuristic filter when API key is not configured.
package ai

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/FYFran/sentinel/internal/report"
)

// ── Constants ──

const (
	triageBatchSize = 5                 // findings per batch (Pro handles larger prompts reliably)
	triageMaxTokens = 2048              // max output tokens per batch
	triageTimeout   = 60 * time.Second  // per-batch timeout
	triageRateRPM   = 30                // DeepSeek Pro: 30 RPM
)

// ── Prompt ──

const flashSystemPrompt = `You triage security SAST findings. Output JSON only.

For each finding, classify:
- "TP": real vulnerability — user input reaches dangerous sink without sanitization
- "FP": false positive — test code, config, already sanitized, code quality rule, not exploitable
- "UNCERTAIN": need more context to decide

Rules:
- Hardcoded secrets (API keys, passwords, tokens) → TP (confidence 0.95)
- Test files, testdata, demo/example code → FP
- Code quality rules (not security) → FP
- Command injection: TP ONLY if user input flows into shell command. CLI tools, admin scripts → FP.
- SQL injection: TP ONLY if user input in raw SQL via string concat. ORM/parameterized → FP.
- Weak crypto (MD5/SHA1): TP ONLY if used for security (passwords). Non-security (checksums) → FP.
- Path traversal: TP ONLY if user input in file open WITHOUT path sanitization.
- Subprocess/shell=True: TP if web-facing, FP if CLI/internal tool.

Respond ONLY with this exact JSON format:
{"findings":[{"id":"0","verdict":"TP|FP|UNCERTAIN","confidence":0.0-1.0,"reason":"one sentence"}]}`

const flashUserPrompt = `Triage these %d findings. Return JSON for ALL %d.

Findings:
%s`

// ── Types ──

type triageInput struct {
	ID       string `json:"id"`
	Tool     string `json:"tool"`
	Category string `json:"category"`
	Severity string `json:"severity"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Title    string `json:"title"`
	Message  string `json:"message"`
	Code     string `json:"code"`
}

type triageResponse struct {
	Findings []triageVerdict `json:"findings"`
}

type triageVerdict struct {
	ID         interface{} `json:"id"`
	Verdict    string      `json:"verdict"`
	Confidence float64     `json:"confidence"`
	Reason     string      `json:"reason"`
}

func cacheKey(f *report.Finding) string {
	raw := fmt.Sprintf("%s|%s|%d|%s", f.Tool, f.FilePath, f.LineNumber, f.Category)
	h := sha256.Sum256([]byte(raw))
	return fmt.Sprintf("%x", h[:16])
}

func verdictID(v triageVerdict) string {
	switch id := v.ID.(type) {
	case string:
		return strings.TrimSpace(id)
	case float64:
		return fmt.Sprintf("%.0f", id)
	default:
		return fmt.Sprintf("%v", id)
	}
}

// ── Triage Cache ──

type TriageCache struct {
	mu        sync.RWMutex
	entries   map[string]triageVerdict
	createdAt map[string]int64
	filePath  string
	dirty     bool
}

const cacheMaxAgeSeconds = 86400 // 24 hours

func getTriageCache() *TriageCache {
	cacheDir, _ := os.UserCacheDir()
	cachePath := cacheDir + "/sentinel/triage_cache.json"
	os.MkdirAll(cacheDir+"/sentinel", 0755)

	c := &TriageCache{
		entries:   make(map[string]triageVerdict),
		createdAt: make(map[string]int64),
		filePath:  cachePath,
	}

	data, err := os.ReadFile(cachePath)
	if err != nil {
		return c
	}

	type cacheFile struct {
		Entries   map[string]triageVerdict `json:"entries"`
		CreatedAt map[string]int64         `json:"created_at"`
	}
	var cf cacheFile
	if err := json.Unmarshal(data, &cf); err != nil {
		return c
	}

	now := time.Now().Unix()
	for k, v := range cf.Entries {
		ts := cf.CreatedAt[k]
		if now-ts > cacheMaxAgeSeconds {
			continue
		}
		c.entries[k] = v
		c.createdAt[k] = ts
	}
	return c
}

func (c *TriageCache) Lookup(f *report.Finding) (triageVerdict, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	v, ok := c.entries[cacheKey(f)]
	return v, ok
}

func (c *TriageCache) Store(f *report.Finding, v triageVerdict) {
	c.mu.Lock()
	key := cacheKey(f)
	c.entries[key] = v
	c.createdAt[key] = time.Now().Unix()
	c.dirty = true
	c.mu.Unlock()
}

func (c *TriageCache) Save() {
	c.mu.RLock()
	if !c.dirty {
		c.mu.RUnlock()
		return
	}
	entries := make(map[string]triageVerdict, len(c.entries))
	createdAt := make(map[string]int64, len(c.createdAt))
	for k, v := range c.entries {
		entries[k] = v
	}
	for k, v := range c.createdAt {
		createdAt[k] = v
	}
	c.mu.RUnlock()

	type cacheFile struct {
		Entries   map[string]triageVerdict `json:"entries"`
		CreatedAt map[string]int64         `json:"created_at"`
	}
	cf := cacheFile{Entries: entries, CreatedAt: createdAt}
	data, _ := json.MarshalIndent(cf, "", "  ")
	os.WriteFile(c.filePath, data, 0644)
	c.mu.Lock()
	c.dirty = false
	c.mu.Unlock()
}

// ── Client ──

func newTriageClient() *Client {
	apiKey := os.Getenv("DEEPSEEK_API_KEY")
	if apiKey == "" {
		apiKey = os.Getenv("SENTINEL_AI_KEY")
	}
	if apiKey == "" {
		return nil
	}

	endpoint := os.Getenv("SENTINEL_AI_ENDPOINT")
	if endpoint == "" {
		endpoint = "https://api.deepseek.com/v1"
	}

	model := os.Getenv("SENTINEL_AI_MODEL")
	if model == "" {
		model = "deepseek-v4-pro"
	}

	client := NewClient(endpoint, apiKey, model)
	client.SetRateLimiter(NewTokenBucketLimiter(triageRateRPM))
	return client
}

// ── Public API ──

// Filter applies AI-powered noise filtering to findings.
// Uses DeepSeek Flash when available, falls back to heuristics.
func Filter(findings []report.Finding) ([]report.Finding, []report.Finding) {
	if len(findings) == 0 {
		return findings, nil
	}

	// Step 1: Check cache
	cache := getTriageCache()
	cacheHits := 0
	for i := range findings {
		if findings[i].AIConfidence > 0 {
			continue
		}
		if v, ok := cache.Lookup(&findings[i]); ok {
			findings[i] = applyVerdict(findings[i], v)
			cacheHits++
		}
	}
	if cacheHits > 0 {
		fmt.Fprintf(os.Stderr, "[ai] cache hit: %d/%d\n", cacheHits, len(findings))
	}
	if cacheHits == len(findings) {
		return splitVisible(findings)
	}

	// Step 2: Collect uncached findings
	var uncached []report.Finding
	for _, f := range findings {
		if f.AIConfidence == 0 {
			uncached = append(uncached, f)
		}
	}

	// Step 3: DeepSeek Pro triage
	client := newTriageClient()
	var enriched []report.Finding
	if client != nil && client.Available() {
		fmt.Fprintf(os.Stderr, "[ai] DeepSeek Pro triaging %d findings (model: %s)\n", len(uncached), client.Model())
		enriched = runFlashTriage(uncached, client, cache)
	} else {
		fmt.Fprintf(os.Stderr, "[ai] DeepSeek unavailable — set DEEPSEEK_API_KEY for AI triage. Using heuristic fallback.\n")
		enriched = heuristicFilterBatch(uncached)
	}

	cache.Save()

	// Step 4: Merge cached + newly triaged
	result := make([]report.Finding, 0, len(findings))
	enrichedIdx := 0
	for i := range findings {
		if findings[i].AIConfidence > 0 {
			result = append(result, findings[i])
		} else if enrichedIdx < len(enriched) {
			result = append(result, enriched[enrichedIdx])
			enrichedIdx++
		}
	}

	if client != nil {
		fmt.Fprintf(os.Stderr, "[ai] triage complete: %d findings, cost $%.4f\n",
			len(result), client.Cost.CostUSD(client.Model()))
	}

	return splitVisible(result)
}

// ── DeepSeek Flash Triage ──

func runFlashTriage(findings []report.Finding, client *Client, cache *TriageCache) []report.Finding {
	batches := batchFindings(findings, triageBatchSize)
	var allResults []report.Finding

	for batchIdx, batch := range batches {
		// Build inputs
		inputs := make([]triageInput, len(batch))
		for i, f := range batch {
			inputs[i] = triageInput{
				ID:       fmt.Sprintf("%d", i),
				Tool:     string(f.Tool),
				Category: f.Category,
				Severity: string(f.Severity),
				File:     f.FilePath,
				Line:     f.LineNumber,
				Title:    f.Title,
				Message:  truncate(f.Message, 300),
				Code:     truncate(f.CodeSnippet, 500),
			}
		}

		inputsJSON, err := json.MarshalIndent(inputs, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "[ai] batch %d marshal error: %v\n", batchIdx+1, err)
			allResults = append(allResults, batch...)
			continue
		}

		prompt := fmt.Sprintf(flashUserPrompt, len(batch), len(batch), string(inputsJSON))

		ctx, cancel := context.WithTimeout(context.Background(), triageTimeout)
		var result triageResponse
		err = client.ChatJSON(ctx, flashSystemPrompt, prompt, &result, triageMaxTokens)
		cancel()

		if err != nil {
			fmt.Fprintf(os.Stderr, "[ai] batch %d/%d failed: %v — using heuristic for this batch\n",
				batchIdx+1, len(batches), err)
			allResults = append(allResults, heuristicFilterBatch(batch)...)
			continue
		}

		// Map verdicts back by numeric ID
		verdictMap := make(map[string]triageVerdict, len(result.Findings))
		for _, v := range result.Findings {
			verdictMap[verdictID(v)] = v
		}

		matched := 0
		for i, f := range batch {
			key := fmt.Sprintf("%d", i)
			if v, ok := verdictMap[key]; ok {
				batch[i] = applyVerdict(f, v)
				cache.Store(&f, v)
				matched++
			} else {
				batch[i] = f
			}
		}

		if matched > 0 {
			fmt.Fprintf(os.Stderr, "[ai] batch %d/%d: %d/%d matched\n",
				batchIdx+1, len(batches), matched, len(batch))
		}
		allResults = append(allResults, batch...)
	}

	return allResults
}

// ── Verdict Application ──

func applyVerdict(f report.Finding, v triageVerdict) report.Finding {
	rawConf := v.Confidence
	f.AIRawConfidence = rawConf
	f.AIVerdict = v.Verdict
	f.AIConfidence = rawConf

	switch v.Verdict {
	case "TP":
		if rawConf >= 0.85 {
			f.Confidence = report.ConfidenceConfirmed
		} else {
			f.Confidence = report.ConfidenceNeedsReview
			f.AIVerdict = "UNCERTAIN"
		}
		if v.Reason != "" {
			f.Description += fmt.Sprintf("\n[AI: TP %.0f%% — %s]", rawConf*100, v.Reason)
		}
	case "FP", "LIKELY_FP":
		f.Confidence = report.ConfidenceNeedsReview
		// Downgrade severity for confident FPs
		if f.Severity == report.SevCritical || f.Severity == report.SevHigh {
			f.Severity = report.SevLow
		} else if f.Severity == report.SevMedium {
			f.Severity = report.SevInfo
		}
		if v.Reason != "" {
			f.Description += fmt.Sprintf("\n[AI: FP %.0f%% — %s]", rawConf*100, v.Reason)
		}
	case "UNCERTAIN":
		f.Confidence = report.ConfidenceNeedsReview
		if v.Reason != "" {
			f.Description += fmt.Sprintf("\n[AI: Uncertain %.0f%% — %s]", rawConf*100, v.Reason)
		}
	}
	return f
}

// ── Heuristic Fallback ──

func heuristicFilterBatch(findings []report.Finding) []report.Finding {
	result := make([]report.Finding, len(findings))
	for i := range findings {
		f := findings[i]
		heuristicFilter(&f)
		result[i] = f
	}
	return result
}

func heuristicFilter(f *report.Finding) {
	msg := strings.ToLower(f.Message)
	cat := strings.ToLower(f.Category)

	// Gitleaks: generic entropy matches on config files
	if f.Tool == "gitleaks" {
		if strings.Contains(msg, "generic") && strings.Contains(msg, "entropy") {
			f.AIConfidence = 0.60
			f.AIRawConfidence = 0.60
			f.AIVerdict = "FP"
			f.Confidence = report.ConfidenceNeedsReview
			f.Description += "\n[heuristic: FP — generic entropy match, likely config value]"
			return
		}
		// Gitleaks: doc/config files
		fileLower := strings.ToLower(f.FilePath)
		if strings.Contains(fileLower, "readme") || strings.Contains(fileLower, ".md") ||
			strings.Contains(fileLower, "changelog") || strings.Contains(fileLower, "license") ||
			strings.Contains(fileLower, ".toml") || strings.Contains(fileLower, ".yml") {
			f.AIConfidence = 0.60
			f.AIRawConfidence = 0.60
			f.AIVerdict = "FP"
			f.Confidence = report.ConfidenceNeedsReview
			f.Description += "\n[heuristic: FP — doc/config file, not source]"
			return
		}
	}

	// Semgrep: code-quality rules
	if f.Tool == "semgrep" && (cat == "code-quality" || strings.Contains(msg, "code-quality")) {
		f.AIConfidence = 0.85
		f.AIRawConfidence = 0.85
		f.AIVerdict = "FP"
		f.Confidence = report.ConfidenceNeedsReview
		f.Description += "\n[heuristic: FP — code quality rule, not security]"
		return
	}

	// Bandit: B404 (import subprocess) — almost always FP unless web-facing
	if f.Tool == "bandit" && strings.Contains(msg, "b404") {
		f.AIConfidence = 0.70
		f.AIRawConfidence = 0.70
		f.AIVerdict = "FP"
		f.Confidence = report.ConfidenceNeedsReview
		f.Description += "\n[heuristic: FP — subprocess import, context-dependent]"
		return
	}

	// Test + vendor files
	fileLower := strings.ToLower(f.FilePath)
	if strings.Contains(fileLower, "_test.") || strings.Contains(fileLower, "test_") ||
		strings.Contains(fileLower, "testdata") || strings.Contains(fileLower, "examples/") ||
		strings.Contains(fileLower, "vendor/") || strings.Contains(fileLower, "third_party/") {
		f.AIConfidence = 0.90
		f.AIRawConfidence = 0.90
		f.AIVerdict = "FP"
		f.Confidence = report.ConfidenceNeedsReview
		f.Description += "\n[heuristic: FP — test/example/vendor code]"
		return
	}

	// Default
	f.AIConfidence = 0
	f.AIVerdict = "UNCERTAIN"
}

// ── Helpers ──

func batchFindings(findings []report.Finding, size int) [][]report.Finding {
	var batches [][]report.Finding
	for i := 0; i < len(findings); i += size {
		end := i + size
		if end > len(findings) {
			end = len(findings)
		}
		batches = append(batches, findings[i:end])
	}
	return batches
}

func splitVisible(findings []report.Finding) ([]report.Finding, []report.Finding) {
	var visible, suppressed []report.Finding
	for _, f := range findings {
		if f.AIVerdict == "FP" && f.AIRawConfidence > 0.5 {
			suppressed = append(suppressed, f)
		} else {
			visible = append(visible, f)
		}
	}
	return visible, suppressed
}
