# 🛡️ Sentinel

**AI 代码上线前最后一次安全体检。一条命令，给你安全分数。**

Sentinel 是面向 AI 生成代码（Lovable、Bolt、v0、Cursor、Replit）的轻量级开源安全体检工具。零配置，一条命令扫描整个项目，输出 0-100 安全分数 + 人话解释 + 可直接复制的修复代码。

> 传统 SAST 扫出 200 条告警，你全关了。Sentinel 只告诉你 3 个必须修的问题，每个都有修复指南。

## 安装

```bash
go install github.com/FYFran/sentinel@latest
```

要求 Go 1.21+。可选安装 `gitleaks` 和 `semgrep` 获得更全面的检测：

```bash
# macOS
brew install gitleaks semgrep

# 其他系统
# gitleaks: https://github.com/gitleaks/gitleaks#installing
# semgrep: pip install semgrep
```

## 使用

```bash
sentinel .                        # 扫描当前目录
sentinel /path/to/project         # 扫描指定目录
sentinel . --format html -o report.html   # HTML 报告
sentinel . --format json -o report.json   # JSON 输出
sentinel . --compare              # 跟上次扫描对比分数变化
sentinel . --verbose              # 显示所有已过滤的噪声
sentinel . --no-color             # 禁用颜色输出
```

## 输出示例

```
$ sentinel .

  🔍 Sentinel 安全体检完成

  ┌─────────────────────────────────────────┐
  │      🟢 安全分数  96 / 100              │
  │      🟢 安全                             │
  └─────────────────────────────────────────┘

  🟡 中危 (1)
  ──────────────────────────────────────
  ▸ Stripe 密钥在前端代码里
    影响：任何人打开网站就能拿到密钥，盗刷你的 Stripe 账户
    修复：把密钥移到服务器端环境变量
    ⏱ 约15分钟 · 难度: 简单

  ✅ 通过的检查 (11项)
  ✓ SQL注入检测  ✓ XSS跨站脚本  ✓ CORS配置  ✓ JWT验证  ...

  ──────────────────────────────────────
  2,847 个文件 · typescript · 耗时 12s
  Sentinel v0.1.0 · MIT
```

## 检测能力

Sentinel 使用多开源工具编排，不自研底层 SAST 引擎。

| 语言 | 工具组合 | 检测范围 | 已知局限 |
|------|---------|---------|---------|
| JavaScript / TypeScript | Semgrep p/javascript + p/typescript + eslint-plugin-security + Gitleaks + 幻觉检测 | SQLi, XSS, CORS, JWT, RCE, 路径穿越, 硬编码密钥, 幻觉包 | eslint 需项目已配置 |
| Python | Bandit + Semgrep p/python + 自定义 Vibe 规则 + Gitleaks + 幻觉检测 | SQLi, 命令注入, 反序列化, 弱加密, 硬编码密钥 | Bandit 高噪声（已做3层降噪） |
| Java | SpotBugs + FindSecBugs (144 security detectors) + Semgrep p/java + Gitleaks | SQLi, XSS, XXE, SSRF, 命令注入, 弱加密, 硬编码密钥 | 需要编译后的 .class 文件；FindSecBugs 插件需单独下载 |
| Go | gosec (50+ rules) + Semgrep p/trailofbits (15 rules) + Gitleaks | SQLi, 命令注入, 路径穿越, 弱加密, 硬编码密钥, 内存安全 | gosec 以文件为单位，跨文件 taint 覆盖不足 |
| Rust | cargo-audit / cargo-deny + Gitleaks | **依赖 CVE 检测**（RustSec advisory DB），硬编码密钥 | **不支持 Rust 源码 SAST** — 开源生态尚无成熟工具 |
| C / C++ | cppcheck (~200 checks) + Semgrep p/c + Gitleaks | 内存安全（溢出/泄漏/悬垂指针）、格式化字符串、命令注入 | 无法覆盖全部内存安全场景；需手动 review 复杂漏洞 |
| Ruby | Brakeman (~100 checks, Rails) + Semgrep p/ruby + Gitleaks | SQLi, XSS, 命令注入, 反序列化, Mass Assignment, 会话安全 | Brakeman 仅适用 Rails 项目；纯 Ruby 项目覆盖有限 |
| PHP | Semgrep p/php (40+ rules) + composer audit + Gitleaks | SQLi, XSS, 反序列化, 弱加密, 依赖 CVE | composer audit 需 composer.lock |

> **诚实标注：** Sentinel 不能保证找出所有安全问题。它检查的是 AI 代码中最常见的漏洞类型。如果 Sentinel 说安全，不代表你的应用完全没有漏洞——但说明常见的坑都填上了。Rust 源码 SAST、C/C++ 复杂内存溢出等场景超出当前开源工具的能力边界。

### Sentinel 找不出的漏洞（诚实标注）

下表列出 SAST 工具先天的能力盲区。这些不是 bug，是方法论边界。

| 漏洞类型 | 为什么找不出 | 推荐补足 |
|---------|-------------|---------|
| 业务逻辑漏洞（IDOR、越权、负数退款） | SAST 看代码不看意图，不懂"这个订单号不该被这个用户看到" | 行为测试 / E2E |
| 多步工作流绕过 | SAST 分析孤立函数，不知晓"注册→审核→支付"的状态机 | 功能测试 / 状态机验证 |
| 运行时竞态条件 | 代码里不存在可检测的静态模式，只有并发跑起来才知道 | DAST / 混沌工程 |
| 依赖已知 CVE（第三方库） | SAST 只扫你的代码，不看依赖链 | Dependabot / Snyk / OSV |
| Rust 源码漏洞 | 开源生态至今无成熟 Rust SAST 工具（Semgrep Rust 规则仅实验级） | cargo-audit（仅 CVE），人工 review |
| 跨文件数据流（Go 等） | gosec 以单文件为分析单位，不追踪跨 package 的 taint | CodeQL（需编译项目 + 编译命令） |
| C/C++ 复杂内存漏洞（UAF、double-free） | cppcheck 仅覆盖简单模式，深度分析需符号执行 | clang-analyzer / Coverity |
| AI 生成的"看似对但逻辑歪"的代码 | 语法正确、无已知漏洞模式、但业务逻辑错误 | 人工 code review + E2E |

### SAST 工具的数学天花板

**SAST 最高检出率约 44.7%**（Semgrep + CodeQL + Snyk + SonarQube 四件套，OWASP Benchmark 全量测试，2025）。

行业内 40-60% 的告警是误报。Sentinel 用启发式降噪 + 4 层去重把噪音压到 **~10 条/项目**（visible），但召回率和误报率是零和博弈——降低误报必然漏掉一些真漏洞。

Sentinel 的价值不是"找出全部"，而是：**比你人工 review 找得多，比你跑裸 semgrep 噪音少。**

## 技术架构

```
CLI (cmd/sentinel/)
    │
    ├── Language Detector   → 自动检测 JS/TS/Python/Java/Go/Rust/C/C++/Ruby/PHP
    ├── Scanner Registry    → 15+ 扫描器编排（gosec/bandit/eslint/brakeman/cppcheck/cargo-audit...）
    ├── Dedup Engine        → 4层去重（精确 → CWE同工具 → CWE跨工具 → TF-IDF语义）
    ├── AI Noise Filter     → 启发式噪声过滤（可选接 DeepSeek Pro；Flash 不可用）
    ├── Score Calculator    → 0-100 Lighthouse 式评分
    ├── Fix Guide Generator → 语言匹配修复模板（含修复代码）
    └── Output Formatter    → 终端彩色 / HTML / JSON / Markdown
```

## 与铁壁（Ironwall）的关系

- **铁壁** = 专业安全引擎，面向安全工程师，全面检测 + 批量审计
- **Sentinel** = 大众安全产品，面向 AI 代码使用者，一键体检 + 修复指南

二者技术同源，产品分层。Sentinel 复用了铁壁的核心引擎代码（去重、AI 过滤、缓存）。

## 路线图

- [x] Phase 1: JS/TS 安全体检 MVP — 4 周
- [x] Phase 2: Python 支持 — Bandit + Semgrep + 幻觉包检测
- [x] Phase 3: 多语言扩展 — Java (SpotBugs+FindSecBugs) / Go (gosec+trailofbits) / Rust (cargo-audit) / C/C++ (cppcheck) / Ruby (brakeman) / PHP (semgrep+composer)
- [x] Phase 4: 稳定性加固 — CombinedOutput 全局修复 / nil/empty 语义统一 / 跨工具 CWE 去重 / Windows 路径规范化
- [ ] Phase 5: MCP Server — Cursor/Claude Code 内实时调用
- [ ] Phase 6: 增量扫描 — 仅扫描 git diff，秒级完成
- [ ] Phase 7: Web Dashboard — 团队扫描历史 + 趋势分析

## 开源协议

MIT License — 自由使用、修改、分发。
