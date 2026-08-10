// Package ai provides AI-powered noise filtering for security findings.
package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/rand"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// ── Rate Limiter ──

// RateLimiter enforces a maximum request rate before API calls.
type RateLimiter interface {
	Wait(ctx context.Context) error
}

type tokenBucketLimiter struct {
	rate       float64
	maxTokens  float64
	tokens     float64
	lastRefill time.Time
	mu         sync.Mutex
}

// NewTokenBucketLimiter creates a rate limiter for the given RPM.
func NewTokenBucketLimiter(maxRPM int) RateLimiter {
	rate := float64(maxRPM) / 60.0
	return &tokenBucketLimiter{
		rate:       rate,
		maxTokens:  float64(maxRPM),
		tokens:     float64(maxRPM),
		lastRefill: time.Now(),
	}
}

func (l *tokenBucketLimiter) Wait(ctx context.Context) error {
	l.mu.Lock()
	now := time.Now()
	elapsed := now.Sub(l.lastRefill).Seconds()
	l.tokens = math.Min(l.maxTokens, l.tokens+elapsed*l.rate)
	l.lastRefill = now

	if l.tokens >= 1.0 {
		l.tokens--
		l.mu.Unlock()
		return nil
	}
	waitTime := time.Duration((1.0-l.tokens)/l.rate) * time.Second
	l.mu.Unlock()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(waitTime):
	}

	l.mu.Lock()
	l.tokens = math.Min(l.maxTokens, l.tokens+time.Since(l.lastRefill).Seconds()*l.rate)
	l.lastRefill = time.Now()
	l.tokens--
	l.mu.Unlock()
	return nil
}

// ── Cost Tracker ──

// CostTracker accumulates token usage and computes cost.
type CostTracker struct {
	PromptTokens     int
	CompletionTokens int
	Calls            int
	Errors           int
	mu               sync.Mutex
}

// Add records usage from a single API call.
func (ct *CostTracker) Add(prompt, completion int) {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	ct.PromptTokens += prompt
	ct.CompletionTokens += completion
	ct.Calls++
}

// CostUSD estimates cost in USD using DeepSeek pricing (August 2026).
func (ct *CostTracker) CostUSD(model string) float64 {
	rates := map[string][2]float64{ // per 1M tokens: [input, output]
		"deepseek-v4-flash": {0.14, 0.28},
		"deepseek-v4-pro":   {0.435, 0.87},
		"deepseek-chat":     {0.14, 0.28},
		"deepseek-reasoner": {0.55, 2.19},
	}
	if r, ok := rates[model]; ok {
		return float64(ct.PromptTokens)/1e6*r[0] + float64(ct.CompletionTokens)/1e6*r[1]
	}
	return 0
}

// Summary returns a human-readable usage summary.
func (ct *CostTracker) Summary(model string) string {
	return fmt.Sprintf("%d calls, %d prompt + %d completion tokens, $%.4f",
		ct.Calls, ct.PromptTokens, ct.CompletionTokens, ct.CostUSD(model))
}

// ── Constants ──

const (
	defaultHTTPTimeout = 120 * time.Second
	defaultMaxRetries  = 2
)

// ── Client ──

// Client is a minimal OpenAI-compatible API client.
type Client struct {
	endpoint   string
	apiKey     string
	model      string
	httpClient *http.Client
	Cost       CostTracker
	MaxRetries int
	rateLimiter RateLimiter
	rng         *rand.Rand
	rngMu       sync.Mutex
}

// NewClient creates a new AI client.
func NewClient(endpoint, apiKey, model string) *Client {
	return &Client{
		endpoint: strings.TrimRight(endpoint, "/"),
		apiKey:   apiKey,
		model:    model,
		httpClient: &http.Client{
			Timeout: defaultHTTPTimeout,
		},
		MaxRetries: defaultMaxRetries,
		rng:        rand.New(rand.NewSource(time.Now().UnixNano())),
	}
}

// SetRateLimiter attaches a rate limiter to this client.
func (c *Client) SetRateLimiter(rl RateLimiter) {
	c.rateLimiter = rl
}

// Available returns true if the client is configured with an API key.
func (c *Client) Available() bool {
	return c.apiKey != ""
}

// Model returns the model name.
func (c *Client) Model() string { return c.model }

// ── Types ──

// Message represents a chat message.
type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// ChatRequest is the request body.
type ChatRequest struct {
	Model       string    `json:"model"`
	Messages    []Message `json:"messages"`
	MaxTokens   int       `json:"max_tokens,omitempty"`
	Temperature float64   `json:"temperature,omitempty"`
}

// ChatResponse is the API response.
type ChatResponse struct {
	ID      string   `json:"id"`
	Choices []Choice `json:"choices"`
	Usage   Usage    `json:"usage"`
}

// Choice is a single completion choice.
type Choice struct {
	Index   int     `json:"index"`
	Message Message `json:"message"`
}

// Usage contains token usage statistics.
type Usage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
	TotalTokens      int `json:"total_tokens"`
}

// ── Core API ──

// ChatJSON sends a chat request and unmarshals the response into target.
func (c *Client) ChatJSON(ctx context.Context, systemPrompt string, userMessage string, target interface{}, maxTokens int) error {
	response, err := c.chat(ctx, systemPrompt, userMessage, 0.1, maxTokens)
	if err != nil {
		return err
	}

	jsonStr := extractJSON(response)
	if jsonStr == "" {
		return fmt.Errorf("no JSON found in AI response (len=%d): %s", len(response), truncate(response, 300))
	}

	if err := json.Unmarshal([]byte(jsonStr), target); err != nil {
		if repaired := repairJSON(jsonStr); repaired != "" {
			if err2 := json.Unmarshal([]byte(repaired), target); err2 == nil {
				return nil
			}
		}
		// Fallback: bare array
		if strings.HasPrefix(strings.TrimSpace(jsonStr), "[") {
			wrapped := `{"findings":` + jsonStr + `}`
			if err2 := json.Unmarshal([]byte(wrapped), target); err2 == nil {
				return nil
			}
		}
		return fmt.Errorf("unmarshal AI JSON (len=%d): %w\nJSON: %s", len(jsonStr), err, truncate(jsonStr, 500))
	}
	return nil
}

func (c *Client) chat(ctx context.Context, systemPrompt, userMessage string, temp float64, maxTokens int) (string, error) {
	messages := []Message{
		{Role: "system", Content: systemPrompt},
		{Role: "user", Content: userMessage},
	}

	reqBody := ChatRequest{
		Model:       c.model,
		Messages:    messages,
		MaxTokens:   maxTokens,
		Temperature: temp,
	}

	body, err := json.Marshal(reqBody)
	if err != nil {
		return "", fmt.Errorf("marshal request: %w", err)
	}

	url := c.endpoint + "/chat/completions"
	maxRetries := c.MaxRetries
	if maxRetries <= 0 {
		maxRetries = defaultMaxRetries
	}

	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(1<<uint(attempt-1)) * time.Second
			if backoff > 15*time.Second {
				backoff = 15 * time.Second
			}
			backoff = c.applyJitter(backoff)
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(backoff):
			}
		}

		if c.rateLimiter != nil {
			if err := c.rateLimiter.Wait(ctx); err != nil {
				return "", fmt.Errorf("rate limiter: %w", err)
			}
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return "", fmt.Errorf("create request: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+c.apiKey)

		resp, err := c.httpClient.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("api call: %w", err)
			continue
		}

		respBody, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			lastErr = fmt.Errorf("read response: %w", readErr)
			continue
		}

		if resp.StatusCode == 429 || resp.StatusCode >= 500 {
			c.Cost.mu.Lock()
			c.Cost.Errors++
			c.Cost.mu.Unlock()
			lastErr = fmt.Errorf("api error %d (retry %d): %s", resp.StatusCode, attempt+1, truncate(string(respBody), 200))
			continue
		}

		if resp.StatusCode != http.StatusOK {
			return "", fmt.Errorf("api error %d: %s", resp.StatusCode, truncate(string(respBody), 300))
		}

		var chatResp ChatResponse
		if err := json.Unmarshal(respBody, &chatResp); err != nil {
			return "", fmt.Errorf("unmarshal response: %w", err)
		}

		c.Cost.mu.Lock()
		c.Cost.PromptTokens += chatResp.Usage.PromptTokens
		c.Cost.CompletionTokens += chatResp.Usage.CompletionTokens
		c.Cost.Calls++
		c.Cost.mu.Unlock()

		if len(chatResp.Choices) == 0 {
			return "", fmt.Errorf("no choices in response")
		}

		content := chatResp.Choices[0].Message.Content
		if content == "" {
			// DeepSeek Flash sometimes returns empty content despite completion tokens.
			// Retry with progressively smaller max_tokens.
			if maxTokens > 256 && attempt < maxRetries {
				if maxTokens > 1024 {
					maxTokens = 1024
				} else {
					maxTokens = 256
				}
				fmt.Fprintf(os.Stderr, "[ai] WARNING: empty content from %s (prompt=%d, completion=%d) — retrying with %d tokens\n",
					c.model, chatResp.Usage.PromptTokens, chatResp.Usage.CompletionTokens, maxTokens)
				lastErr = fmt.Errorf("empty content")
				continue
			}
			fmt.Fprintf(os.Stderr, "[ai] WARNING: empty content from %s (prompt=%d, completion=%d) — giving up\n",
				c.model, chatResp.Usage.PromptTokens, chatResp.Usage.CompletionTokens)
		}
		return content, nil
	}

	return "", fmt.Errorf("all retries exhausted: %w", lastErr)
}

func (c *Client) applyJitter(d time.Duration) time.Duration {
	c.rngMu.Lock()
	jitter := float64(d) * (c.rng.Float64()*0.5 - 0.25)
	c.rngMu.Unlock()
	return d + time.Duration(jitter)
}

// ── JSON Extraction ──

func extractJSON(response string) string {
	response = strings.TrimSpace(response)

	// ```json ... ``` block
	if idx := strings.Index(response, "```json"); idx >= 0 {
		start := idx + len("```json")
		if start < len(response) && response[start] == '\n' {
			start++
		}
		remaining := response[start:]
		if end := strings.LastIndex(remaining, "\n```"); end >= 0 {
			return strings.TrimSpace(remaining[:end])
		}
		if strings.HasSuffix(remaining, "```") {
			return strings.TrimSpace(remaining[:len(remaining)-3])
		}
		if end := strings.Index(remaining, "```"); end >= 0 {
			return strings.TrimSpace(remaining[:end])
		}
	}

	// Find JSON object with "findings" key
	if idx := strings.Index(response, `{"findings"`); idx >= 0 {
		if extracted := extractBalancedJSON(response[idx:]); extracted != "" {
			return extracted
		}
	}
	for _, marker := range []string{`{"verdicts"`, `[{"verdict"`} {
		if idx := strings.LastIndex(response, marker); idx >= 0 {
			if extracted := extractBalancedJSON(response[idx:]); extracted != "" {
				return extracted
			}
		}
	}

	// ``` block without language tag
	if idx := strings.Index(response, "```"); idx >= 0 {
		start := idx + 3
		if start < len(response) && response[start] == '\n' {
			start++
		}
		remaining := response[start:]
		if end := strings.LastIndex(remaining, "\n```"); end >= 0 {
			return strings.TrimSpace(remaining[:end])
		}
		if strings.HasSuffix(remaining, "```") {
			return strings.TrimSpace(remaining[:len(remaining)-3])
		}
	}

	// Fallback: bracket matching from first { or [
	for i, ch := range response {
		if ch == '{' || ch == '[' {
			if result := findMatchingJSON(response, i); result != "" {
				return result
			}
		}
	}

	// Clean JSON check
	if (strings.HasPrefix(response, "{") || strings.HasPrefix(response, "[")) &&
		(strings.HasSuffix(response, "}") || strings.HasSuffix(response, "]")) {
		return response
	}

	return ""
}

func extractBalancedJSON(s string) string {
	if len(s) == 0 {
		return ""
	}
	if idx := strings.IndexByte(s, '{'); idx >= 0 {
		return findMatchingJSON(s, idx)
	}
	if idx := strings.IndexByte(s, '['); idx >= 0 {
		return findMatchingJSON(s, idx)
	}
	return ""
}

func findMatchingJSON(s string, start int) string {
	if start >= len(s) {
		return ""
	}
	open := s[start]
	var close byte
	if open == '{' {
		close = '}'
	} else {
		close = ']'
	}

	depth := 0
	inString := false
	escaped := false

	for i := start; i < len(s); i++ {
		ch := s[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' && inString {
			escaped = true
			continue
		}
		if ch == '"' {
			inString = !inString
			continue
		}
		if inString {
			continue
		}
		if ch == open {
			depth++
		} else if ch == close {
			depth--
			if depth == 0 {
				return s[start : i+1]
			}
		}
	}
	return ""
}

func repairJSON(jsonStr string) string {
	jsonStr = strings.TrimSpace(jsonStr)
	if len(jsonStr) == 0 {
		return ""
	}

	if fixed := trimTrailingProse(jsonStr); fixed != jsonStr {
		return fixed
	}

	var stack []byte
	inString := false
	escaped := false
	for i := 0; i < len(jsonStr); i++ {
		ch := jsonStr[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' && inString {
			escaped = true
			continue
		}
		if ch == '"' {
			inString = !inString
			continue
		}
		if inString {
			continue
		}
		switch ch {
		case '{', '[':
			stack = append(stack, ch)
		case '}':
			if len(stack) > 0 && stack[len(stack)-1] == '{' {
				stack = stack[:len(stack)-1]
			}
		case ']':
			if len(stack) > 0 && stack[len(stack)-1] == '[' {
				stack = stack[:len(stack)-1]
			}
		}
	}

	if len(stack) == 0 {
		return ""
	}

	suffix := ""
	for i := len(stack) - 1; i >= 0; i-- {
		if stack[i] == '{' {
			suffix += "}"
		} else {
			suffix += "]"
		}
	}
	if len(suffix) > 3 {
		return ""
	}
	return jsonStr + suffix
}

func trimTrailingProse(s string) string {
	if len(s) < 2 {
		return s
	}
	lastBrace := strings.LastIndexByte(s, '}')
	lastBracket := strings.LastIndexByte(s, ']')

	var candidate string
	if lastBrace > lastBracket && lastBrace > 0 {
		candidate = s[:lastBrace+1]
	} else if lastBracket > 0 {
		candidate = s[:lastBracket+1]
	} else {
		return s
	}

	var test interface{}
	if json.Unmarshal([]byte(candidate), &test) == nil {
		return candidate
	}
	return s
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
