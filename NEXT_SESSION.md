# Sentinel 下阶段执行计划 — 2026-08-10

## 背景

上轮完成：Sentinel 15个扫描器/9种语言集成 + 全量测试体系(~300 tests, 84语料文件, 25边界用例)。

剩余4个问题（全可修，非结构性）。

---

## P0-1: semgrep稳定性加固 (30min)

**病因：** Windows原生支持2025秋天才出。semgrep偶发hang。已有60s context timeout兜底。

**修改文件：** `internal/runner/runner.go` — `runSemgrep`函数

**具体改动：**
```go
// 给 semgrep args 追加稳定性参数
args = append(args,
    "--timeout", "30",          // 单文件超时30s
    "--jobs", "1",              // 单线程，避免Windows多进程hang
    "--max-memory", "1024",     // 内存上限1GB
    "--max-target-bytes", "500000", // 跳过>500KB文件
)
```

**验证：** `go test -count=3 -run TestSemgrepCmd ./internal/runner/`

---

## P0-2: 隐藏目录排除 (30min)

**病因：** B3边界测试发现 node_modules/.git 内文件仍计入 ScannedFiles=3。

**修改文件：** `internal/language/detect.go` — 查 `CountFiles` 或 `Detect` 函数

**具体改动：** 文件遍历时跳过这些目录：
```
.git  .svn  node_modules  __pycache__  vendor  dist  build
.next  .nuxt  target  .tox  .venv  venv  .pytest_cache
```

**验证：** `go test -count=1 -run TestB3_HiddenDirectories ./internal/boundary/`

---

## P0-3: 盲区文档 (1h)

**修改文件：** `README.md` — 在"诚实标注"节后面加一节

**内容：**

### Sentinel 找不出的漏洞（诚实标注）

| 漏洞类型 | 为什么找不出 | 推荐补足工具 |
|---------|-------------|------------|
| 业务逻辑漏洞（IDOR、越权、负数退款） | SAST 看代码不看意图 | 行为测试 / E2E |
| 多步工作流绕过 | SAST 看孤立函数 | 功能测试 / 状态机验证 |
| 运行时竞态条件 | 代码里不存在可检测模式 | DAST / 混沌工程 |
| 依赖已知 CVE | SAST 不看第三方代码 | Dependabot / Snyk |
| Rust 源码漏洞 | 生态无成熟 SAST 工具 | cargo-audit（仅 CVE） |
| 跨文件数据流（Go 等） | gosec 单文件分析 | CodeQL（需编译项目） |

### SAST 工具的本质局限

SAST 工具最高检出率约 44.7%（Semgrep+CodeQL+Snyk+SonarQube 四件套对 OWASP Benchmark 的结果）。
行业内 40-60% 的告警是误报。Sentinel 用 AI + 4 层去重降到 ~10 visible per project。

---

## P0-4: .semgrepignore 模板 (30min)

**修改文件：** 新增 `rules/semgrepignore.template`

**内容：** 排除不该扫的目录
```
node_modules/
.git/
dist/
build/
.next/
.nuxt/
target/
vendor/
__pycache__/
*.min.js
*.min.css
*.bundle.js
```

`runSemgrep` 函数检测目标目录是否存在 `.semgrepignore`，不存在则自动复制模板。

---

## P1 (可选，下轮): Bearer 评估

调研 [Bearer](https://github.com/Bearer/bearer) 作为 Go/Python 深度扫描层。Bearer 做数据流分析，对 Go 有比 gosec 更好的跨函数 taint 覆盖。若能接入，Go 盲区"跨文件 taint"可部分解决。

评估维度：
- 安装难度（是否单二进制）
- 输出格式（JSON? SARIF?）
- 规则数量和质量（Go+Python各多少条）
- 与 Sentinel runner 接口兼容性

---

## 总工时：P0 约 2.5h，P1 约 2h
