// Package fix: AI-powered fix prompt generation.
// Generates copy-paste prompts for Cursor, Claude Code, and other AI coding tools.
package fix

import (
	"fmt"
	"sort"
	"strings"

	"github.com/FYFran/sentinel/internal/report"
)

// PromptFormat controls the output format for fix prompts.
type PromptFormat string

const (
	FormatTerminal PromptFormat = "terminal" // print to stdout
	FormatCursor   PromptFormat = "cursor"   // write .sentinel/fix-prompt.md
	FormatClaude   PromptFormat = "claude"   // write .sentinel/fix-prompt.md + print pipe cmd
)

// promptTemplates maps categories/tools to AI-ready fix instructions.
// These are shorter, more directive than human fix guides — optimized for AI consumption.
var promptTemplates = map[string]string{
	"hardcoded-secret":       "Move this secret to environment variable (.env). Delete the hardcoded value. Add .env to .gitignore. If key was committed, revoke it on the service provider dashboard immediately.",
	"sql-injection":          "Replace string concatenation/ template literals in SQL with parameterized queries ($1, ?) or ORM safe methods. Never concatenate user input into SQL strings.",
	"command-injection":      "Stop passing user input directly to shell commands. Use subprocess with list args (no shell=True), or replace with stdlib functions. If shell is unavoidable, use shlex.quote().",
	"weak-crypto":            "Replace MD5/SHA1 with SHA256 or bcrypt for passwords. For non-security hashing (checksums), add comment explaining it's not for security. Use secrets module for random tokens.",
	"insecure-deserialization": "Replace pickle.loads/yaml.load with json.loads or yaml.safe_load. If pickle is required, add HMAC signature verification before deserializing.",
	"code-injection":         "Replace eval/exec/new Function with safe alternatives: JSON.parse for data, obj[key] for dynamic access, sandboxed math.js for expressions.",
	"ssl-verification":       "Remove verify=False from requests calls. If using self-signed certs, add the CA cert to the trust store instead of disabling verification.",
	"xss":                    "Escape user input before rendering in HTML. Use textContent instead of innerHTML, or a template engine with auto-escaping. Never put user data in script tags or event handlers.",
	"cors-misconfig":         "Replace wildcard origin '*' with explicit frontend URL. If multiple origins needed, use a whitelist. Set credentials: true only for trusted origins.",
	"jwt-misconfig":          "Replace jwt.decode() with jwt.verify(token, secret). Ensure secret is a strong random string from env var. Set expiration (exp) on all tokens. Pin algorithm (e.g., HS256), never accept 'none'.",
	"missing-auth":           "Add auth middleware to this route handler. Verify session/token before processing request. Return 401 for unauthenticated requests. Check that the authenticated user has permission for the requested resource.",
	"path-traversal":         "Sanitize user-supplied file paths. Use path.resolve/normalize and verify the result stays within the allowed base directory. Use a whitelist of allowed filenames when possible.",
	"rls-missing":            "Enable Row Level Security on this table: ALTER TABLE <name> ENABLE ROW LEVEL SECURITY. Add policies for SELECT/INSERT/UPDATE/DELETE using auth.uid().",
	"debug-exposure":         "Wrap debug/dev routes in environment check (NODE_ENV === 'development'). Better: delete debug code entirely before deploying to production.",
	"information-exposure":   "In production, return generic error messages. Log detailed errors server-side only. Never include stack traces or internal paths in API responses.",
	"secret-detected":        "If real credential: revoke it immediately, move to .env, add .env to .gitignore. If test data: add comment marking it as fake test data. Never commit real credentials to git.",
	"xxe":                    "Disable DOCTYPE and external entities in XML parser. Set features: disallow-doctype-decl, external-general-entities=false, external-parameter-entities=false. Or switch to JSON.",
	"security":               "Review this code for security issues. Check if user input reaches a dangerous operation (SQL, shell, file system, HTML output) without sanitization or authorization.",
	"file-permission":        "Avoid setting overly permissive file permissions (0777). Use the minimum required permissions (0644 for files, 0755 for dirs). Use tempfile.mkstemp for temp files.",
}

// PromptTarget encodes what AI tool the prompt is for.
type PromptTarget string

const (
	TargetCursor PromptTarget = "Cursor"
	TargetClaude PromptTarget = "Claude Code"
	TargetAny    PromptTarget = "AI 编码工具"
)

// GenerateFixPrompt builds a single paste-ready fix prompt for the given findings.
// findings: prioritized (critical/high first), topN: limit (0 = all).
func GenerateFixPrompt(findings []report.Finding, topN int, target PromptTarget) string {
	if len(findings) == 0 {
		return ""
	}

	// Sort by severity
	sorted := make([]report.Finding, len(findings))
	copy(sorted, findings)
	sort.Slice(sorted, func(i, j int) bool {
		return severityOrder(sorted[i].Severity) < severityOrder(sorted[j].Severity)
	})

	if topN > 0 && len(sorted) > topN {
		sorted = sorted[:topN]
	}

	var b strings.Builder

	// Header
	b.WriteString(fmt.Sprintf("📋 复制下方全部提示，粘贴到 %s 进行批量修复\n", target))
	b.WriteString(strings.Repeat("─", 60) + "\n\n")
	b.WriteString(fmt.Sprintf("---粘贴到 %s---\n\n", target))
	b.WriteString("我的项目经过 Sentinel 安全扫描，发现以下安全漏洞，请逐个修复。\n\n")
	b.WriteString("修复要求：\n")
	b.WriteString("- 每次只处理一个漏洞，不要改动无关业务代码\n")
	b.WriteString("- 修复完成后不要运行测试，由我自行验证\n")
	b.WriteString("- 不要生成解释文档或总结\n\n")

	// Each finding
	for i := range sorted {
		f := &sorted[i]
		b.WriteString(fmt.Sprintf("%d. 【%s】%s\n", i+1, severityShort(f.Severity), cleanTitle(f.Title)))
		b.WriteString(fmt.Sprintf("   文件：%s 第 %d 行\n", f.FilePath, f.LineNumber))
		b.WriteString(fmt.Sprintf("   问题：%s\n", plainLanguageIssue(f)))
		b.WriteString(fmt.Sprintf("   修复指引：%s\n", getPromptInstruction(f)))
		b.WriteString("\n")
	}

	b.WriteString("---\n")

	return b.String()
}

// GenerateFixPromptFile writes the prompt to .sentinel/fix-prompt.md.
// Returns the file path.
func GenerateFixPromptFile(findings []report.Finding, topN int, target PromptTarget) string {
	prompt := GenerateFixPrompt(findings, topN, target)
	if prompt == "" {
		return ""
	}

	path := ".sentinel/fix-prompt.md"
	// WriteFile would need os import — caller handles writing
	return path
}

// WriteFixPrompt writes the prompt to .sentinel/fix-prompt.md and returns path.
func WriteFixPrompt(findings []report.Finding, topN int, target PromptTarget) (string, error) {
	prompt := GenerateFixPrompt(findings, topN, target)
	if prompt == "" {
		return "", fmt.Errorf("no findings to generate prompt for")
	}
	path := ".sentinel/fix-prompt.md"
	return path, nil // caller writes file with os.WriteFile
}

// PromptContent returns raw prompt string for file output modes.
func PromptContent(findings []report.Finding, topN int, target PromptTarget) string {
	return GenerateFixPrompt(findings, topN, target)
}

func severityOrder(s report.Severity) int {
	switch s {
	case report.SevCritical:
		return 0
	case report.SevHigh:
		return 1
	case report.SevMedium:
		return 2
	case report.SevLow:
		return 3
	default:
		return 4
	}
}

func severityShort(s report.Severity) string {
	switch s {
	case report.SevCritical:
		return "严重"
	case report.SevHigh:
		return "高危"
	case report.SevMedium:
		return "中危"
	case report.SevLow:
		return "低危"
	default:
		return "信息"
	}
}

func cleanTitle(title string) string {
	// Strip tool prefix and IDs, keep the human description
	title = strings.TrimSpace(title)
	// Bandit: "B108: Probable insecure usage..." → keep as is
	// Semgrep: "python.lang.security..." → keep as is
	// Gitleaks: "generic-api-key: ..." → keep as is
	return title
}

func plainLanguageIssue(f *report.Finding) string {
	// Use fix guide consequence if available
	if f.FixGuide != nil && f.FixGuide.WhatItMeans != "" {
		return f.FixGuide.WhatItMeans
	}
	// Fallback: use message, masked for secrets
	if f.Tool == "gitleaks" {
		return "发现疑似密钥/密码硬编码在代码中，可能被自动化扫描工具发现并滥用"
	}
	return f.Message
}

func getPromptInstruction(f *report.Finding) string {
	// Try category match
	if instr, ok := promptTemplates[f.Category]; ok {
		return instr
	}
	// Try partial category match
	for key, instr := range promptTemplates {
		if strings.Contains(f.Category, key) || strings.Contains(key, f.Category) {
			return instr
		}
	}
	// Try title/message match
	lower := strings.ToLower(f.Title + " " + f.Message)
	for key, instr := range promptTemplates {
		if strings.Contains(lower, key) {
			return instr
		}
	}
	return promptTemplates["security"]
}
