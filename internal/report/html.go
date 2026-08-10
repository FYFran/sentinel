package report

import (
	"fmt"
	"html"
	"os"
	"strings"
	"time"
)

// WriteHTML writes a beautiful self-contained HTML report.
func WriteHTML(result *ScanResult, outputFile string) error {
	var b strings.Builder
	b.WriteString(`<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Sentinel 安全体检报告</title>
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#0f172a;color:#e2e8f0;line-height:1.6;min-height:100vh}
.container{max-width:900px;margin:0 auto;padding:40px 20px}
.header{text-align:center;padding:48px 0 32px}
.header h1{font-size:2rem;font-weight:700;color:#f8fafc;margin-bottom:8px}
.header .subtitle{color:#94a3b8;font-size:.95rem}
.score-card{background:linear-gradient(135deg,#1e293b,#0f172a);border:1px solid #334155;border-radius:16px;padding:40px;text-align:center;margin-bottom:40px}
.score-circle{display:inline-flex;align-items:center;justify-content:center;width:140px;height:140px;border-radius:50%;font-size:3rem;font-weight:800;margin-bottom:16px}
.score-green{background:#065f46;color:#6ee7b7;box-shadow:0 0 40px rgba(110,231,183,.15)}
.score-yellow{background:#78350f;color:#fbbf24;box-shadow:0 0 40px rgba(251,191,36,.15)}
.score-red{background:#7f1d1d;color:#fca5a5;box-shadow:0 0 40px rgba(252,165,165,.15)}
.score-label{font-size:1.25rem;font-weight:600;margin-bottom:4px}
.score-detail{color:#94a3b8;font-size:.85rem}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:16px;margin-bottom:40px}
.meta-item{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:16px;text-align:center}
.meta-value{font-size:1.5rem;font-weight:700;color:#f8fafc}
.meta-label{font-size:.8rem;color:#64748b;margin-top:4px}
.findings-title{font-size:1.25rem;font-weight:700;color:#f8fafc;margin-bottom:20px;display:flex;align-items:center;gap:8px}
.finding-card{background:#1e293b;border:1px solid #334155;border-radius:12px;padding:24px;margin-bottom:16px}
.finding-card.sev-critical{border-left:4px solid #ef4444}
.finding-card.sev-high{border-left:4px solid #f97316}
.finding-card.sev-medium{border-left:4px solid #eab308}
.finding-card.sev-low{border-left:4px solid #3b82f6}
.finding-header{display:flex;justify-content:space-between;align-items:flex-start;margin-bottom:12px;flex-wrap:wrap;gap:8px}
.finding-title{font-size:1.05rem;font-weight:600;color:#f1f5f9}
.severity-badge{display:inline-block;padding:3px 10px;border-radius:20px;font-size:.75rem;font-weight:600;text-transform:uppercase}
.sev-critical .severity-badge{background:#7f1d1d;color:#fca5a5}
.sev-high .severity-badge{background:#431407;color:#fdba74}
.sev-medium .severity-badge{background:#422006;color:#fde047}
.sev-low .severity-badge{background:#172554;color:#93c5fd}
.finding-location{color:#64748b;font-size:.8rem;font-family:'JetBrains Mono','Fira Code',monospace;margin-bottom:8px}
.finding-message{color:#cbd5e1;font-size:.9rem;margin-bottom:16px;line-height:1.5}
.fix-guide{background:#0f172a;border-radius:8px;padding:16px;margin-top:16px}
.fix-guide h4{color:#38bdf8;font-size:.85rem;margin-bottom:8px}
.fix-guide-row{display:flex;gap:24px;margin-bottom:8px;flex-wrap:wrap}
.fix-guide-col{flex:1;min-width:200px}
.fix-guide-label{color:#64748b;font-size:.75rem;text-transform:uppercase;letter-spacing:.05em;margin-bottom:4px}
.fix-guide-value{color:#e2e8f0;font-size:.9rem}
.fix-code{background:#0a0f1a;border:1px solid #1e293b;border-radius:6px;padding:14px;margin-top:8px;font-family:'JetBrains Mono','Fira Code',monospace;font-size:.8rem;color:#a5b4fc;overflow-x:auto;white-space:pre-wrap;line-height:1.5}
.fix-meta{display:flex;gap:16px;margin-top:12px;font-size:.8rem;color:#64748b}
.clear-section{background:#1e293b;border:1px solid #334155;border-radius:12px;padding:24px;margin-bottom:40px}
.clear-section h3{color:#34d399;font-size:1rem;margin-bottom:12px}
.clear-list{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:8px}
.clear-item{color:#94a3b8;font-size:.85rem;padding:6px 0}
.clear-item::before{content:'✓ ';color:#34d399}
.suppressed-section{margin-bottom:40px}
.suppressed-title{font-size:.9rem;color:#64748b;margin-bottom:12px}
.suppressed-item{color:#475569;font-size:.8rem;padding:6px 12px;background:#1e293b;border-radius:6px;margin-bottom:4px}
.footer{text-align:center;padding:32px 0;color:#475569;font-size:.8rem;border-top:1px solid #1e293b}
@media(max-width:600px){.container{padding:20px 12px}.score-circle{width:100px;height:100px;font-size:2rem}}
</style>
</head>
<body>
<div class="container">
`)

	// Header
	b.WriteString(`<div class="header">
<h1>🛡️ Sentinel 安全体检报告</h1>
<div class="subtitle">AI 代码上线前最后一次安检 · ` + time.Now().Format("2006-01-02 15:04") + `</div>
</div>
`)

	// Score card
	scoreClass := "score-green"
	if result.Score < 50 {
		scoreClass = "score-red"
	} else if result.Score < 80 {
		scoreClass = "score-yellow"
	}
	b.WriteString(fmt.Sprintf(`<div class="score-card">
<div class="score-circle %s">%d</div>
<div class="score-label">安全分数 / 100</div>
<div class="score-detail">%d 个问题 · %d 个已过滤 · %dms</div>
</div>
`, scoreClass, result.Score, len(result.Findings), len(result.Suppressed), result.DurationMs))

	// Meta
	b.WriteString(fmt.Sprintf(`<div class="meta">
<div class="meta-item"><div class="meta-value">%d</div><div class="meta-label">扫描文件</div></div>
<div class="meta-item"><div class="meta-value">%s</div><div class="meta-label">检测语言</div></div>
<div class="meta-item"><div class="meta-value">%d</div><div class="meta-label">发现问题</div></div>
<div class="meta-item"><div class="meta-value">%dms</div><div class="meta-label">扫描耗时</div></div>
</div>
`, result.ScannedFiles, result.Language, len(result.Findings), result.DurationMs))

	// Findings
	if len(result.Findings) > 0 {
		b.WriteString(`<div class="findings-title">🔍 需要处理的问题</div>`)
		for _, f := range result.Findings {
			sevClass := "sev-low"
			switch f.Severity {
			case SevCritical:
				sevClass = "sev-critical"
			case SevHigh:
				sevClass = "sev-high"
			case SevMedium:
				sevClass = "sev-medium"
			}

			b.WriteString(fmt.Sprintf(`<div class="finding-card %s">
<div class="finding-header">
<div class="finding-title">%s</div>
<span class="severity-badge">%s</span>
</div>
<div class="finding-location">%s:%d · %s · %s</div>
<div class="finding-message">%s</div>
`,
				sevClass,
				html.EscapeString(f.Title),
				f.Severity,
				html.EscapeString(f.FilePath), f.LineNumber, html.EscapeString(string(f.Tool)), html.EscapeString(f.CWE),
				html.EscapeString(f.Message)))

			// Fix guide
			if f.FixGuide != nil {
				b.WriteString(fmt.Sprintf(`<div class="fix-guide">
<h4>🔧 修复指南</h4>
<div class="fix-guide-row">
<div class="fix-guide-col">
<div class="fix-guide-label">问题是什么</div>
<div class="fix-guide-value">%s</div>
</div>
<div class="fix-guide-col">
<div class="fix-guide-label">不修的后果</div>
<div class="fix-guide-value">%s</div>
</div>
</div>
<div class="fix-guide-row">
<div class="fix-guide-col">
<div class="fix-guide-label">怎么修</div>
<div class="fix-guide-value">%s</div>
</div>
</div>
<div class="fix-code">%s</div>
<div class="fix-meta">
<span>⏱ %s</span>
<span>📊 难度: %s</span>
</div>
</div>`,
					html.EscapeString(f.FixGuide.WhatItMeans),
					html.EscapeString(f.FixGuide.Consequence),
					html.EscapeString(f.FixGuide.HowToFix),
					html.EscapeString(f.FixGuide.FixCode),
					f.FixGuide.TimeEstimate,
					f.FixGuide.Difficulty))
			}
			b.WriteString("</div>\n")
		}
	}

	// Passed checks
	b.WriteString(`<div class="clear-section">
<h3>✅ 通过的检查</h3>
<div class="clear-list">
`)
	passedChecks := GetPassedChecks(result.Findings)
	for _, check := range passedChecks {
		b.WriteString(fmt.Sprintf(`<div class="clear-item">%s</div>`, html.EscapeString(check)))
	}
	b.WriteString("</div></div>\n")

	// Suppressed
	if len(result.Suppressed) > 0 {
		b.WriteString(fmt.Sprintf(`<div class="suppressed-section">
<div class="suppressed-title">⚪ 已过滤的噪声 (%d 条)</div>
`, len(result.Suppressed)))
		for _, f := range result.Suppressed {
			file := f.FilePath
			if file == "" {
				file = f.File
			}
			b.WriteString(fmt.Sprintf(`<div class="suppressed-item">%s: %s:%d — %s</div>`,
				f.Tool, html.EscapeString(file), f.LineNumber, html.EscapeString(f.Title)))
		}
		b.WriteString("</div>\n")
	}

	// Footer
	b.WriteString(fmt.Sprintf(`<div class="footer">
Sentinel v%s · MIT License · 本报告不代表绝对安全，只覆盖 AI 代码中常见的安全问题<br>
扫描目标: %s · %d 个文件
</div>
`, Version, html.EscapeString(result.Target), result.ScannedFiles))

	b.WriteString("</div></body></html>")

	out := b.String()
	if outputFile != "" {
		return os.WriteFile(outputFile, []byte(out), 0644)
	}
	fmt.Print(out)
	return nil
}

// getPassedChecks returns a list of checks that passed (no findings).
func GetPassedChecks(findings []Finding) []string {
	allChecks := []string{
		"SQL 注入检测",
		"XSS 跨站脚本",
		"CORS 配置",
		"JWT 令牌验证",
		"密钥硬编码",
		"Debug 路由暴露",
		"错误信息泄露",
		"Eval 代码注入",
		"密码明文存储",
		"API 权限校验",
		"依赖包完整性",
		"RLS 行级安全",
	}

	failed := make(map[string]bool)
	for _, f := range findings {
		switch f.Category {
		case "sql-injection":
			failed["SQL 注入检测"] = true
		case "xss":
			failed["XSS 跨站脚本"] = true
		case "cors-misconfig":
			failed["CORS 配置"] = true
		case "jwt-misconfig":
			failed["JWT 令牌验证"] = true
		case "hardcoded-secret", "secret-detected":
			failed["密钥硬编码"] = true
		case "debug-exposure":
			failed["Debug 路由暴露"] = true
		case "information-exposure":
			failed["错误信息泄露"] = true
		case "code-injection":
			failed["Eval 代码注入"] = true
		case "weak-crypto":
			failed["密码明文存储"] = true
		case "missing-auth":
			failed["API 权限校验"] = true
		case "hallucination-package":
			failed["依赖包完整性"] = true
		case "rls-missing":
			failed["RLS 行级安全"] = true
		}
	}

	var passed []string
	for _, c := range allChecks {
		if !failed[c] {
			passed = append(passed, c)
		}
	}
	return passed
}
