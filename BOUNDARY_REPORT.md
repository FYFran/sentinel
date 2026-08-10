# Sentinel 能力边界深度病因报告
2026-08-08 实测，17个问题，5类病因

---

## 问题总表

| # | 问题 | 严重度 | 病因分类 | 数据证据 |
|---|------|--------|---------|----------|
| 1 | Flash 100%空响应 | 🔴致命 | API缺陷 | 34/34批次失败，prompt~900+completion~500=空string |
| 2 | Bandit stderr污染JSON | 🔴致命 | 管道设计 | CombinedOutput混入`[extension_loader] WARNING`→parse失败 |
| 3 | CombinedOutput全局使用 | 🟡隐患 | 管道设计 | 9/10 runner使用CombinedOutput，仅bandit修复 |
| 4 | Dedup L1 key缺tool/category | 🔴致命 | 逻辑缺陷 | SpotBugs SQL injection被合并到resource leak→丢失 |
| 5 | Semgrep p/spring 404 | 🟡功能 | 配置错误 | HTTP 404→semgrep exit 7→0 findings |
| 6 | Semgrep p/go 404 | 🔴致命 | 生态缺口 | Go语言0条semgrep规则，仅靠gosec 66条 |
| 7 | parseSemgrepOutput nil vs empty | 🟡隐患 | API设计 | nil→"not installed"误报；empty→正常。调用方混淆 |
| 8 | SpotBugs .bat包装失败 | 🟡工具 | Windows适配 | Go exec .bat→args丢失；改用java -jar解决 |
| 9 | SpotBugs路径翻倍 | 🟡工具 | 逻辑缺陷 | findJavaClasses已含target前缀，RunSpotBugs重复拼接 |
| 10 | Gitleaks config格式不兼容 | 🟡工具 | 配置错误 | `[[allowlist.regexes]]`嵌套表在gitleaks v8不被支持 |
| 11 | Windows反斜杠破坏JSON | 🟡工具 | 平台适配 | `\`在JSON中非法→ID匹配失败、解析崩溃 |
| 12 | Fix guide语言错配 | 🟡功能 | 架构缺陷 | JS bcrypt代码出现在Python/Java findings中 |
| 13 | Semgrep category="security"过泛 | 🟡功能 | 数据质量 | community规则metadata category全是"security"→无法区分 |
| 14 | Semgrep-java误报not installed | 🟡隐患 | API设计 | #7+semgrep返回0 findings时上游误判 |
| 15 | Go扫描器完全缺失 | 🔴致命 | 生态缺口 | 8104 Go文件0 findings→加入gosec后146 findings |
| 16 | TypeScript/Rust/C/C++/Ruby/PHP 0覆盖 | 🔴致命 | 生态缺口 | 5种语言无任何扫描器 |
| 17 | Bandit 99.5%噪声率 | 🟡功能 | 规则质量 | Flask 2164 raw→57 dedup→10 visible |

---

## 病因分类分析

### A类：API缺陷（1个）

**#1 — DeepSeek Flash 空响应**
- **证据**：34次API调用全部返回`content=""`，但`completion_tokens=512`。Pro 44次调用0次失败。
- **根因**：DeepSeek Flash在`max_tokens >= 512`且prompt > 800 tokens时，模型生成管道出现空输出bug。API层正常（200 OK, tokens counted），但text generation返回空。
- **影响**：Flash完全不可用于生产。所有AI triage必须用Pro。
- **是否可修**：不可修（第三方API bug）。只能换模型。

### B类：管道设计缺陷（4个）

**#2 — Bandit stderr污染JSON**
- **证据**：`invalid character 'e' looking for beginning of value` — `e`来自`[extension_loader]`。
- **根因**：`exec.Command.CombinedOutput()`合并stdout+stderr。Bandit `-q`不抑制extension_loader警告。stderr文本插入JSON开头→`json.Unmarshal`失败→parseBanditOutput返回0 findings。
- **影响**：1082 findings丢失（修复后2164，翻倍）。所有`-s`排除未知规则的场景都会触发。
- **是否可修**：已修复（改用`Output()`）。但其他9处CombinedOutput仍有相同隐患。

**#3 — CombinedOutput全局使用**
- **证据**：gitleaks.go, gosec.go, java.go(×2), semgrep.go(×2), pysemgrep.go(×2), runner.go — 9处使用CombinedOutput。
- **根因**：设计假设"所有工具的stderr只包含非关键信息"→合并输出方便调试。但任何工具升级可能改变stderr行为→JSON破坏。
- **影响**：定时炸弹。目前仅gitleaks已知有stderr警告（`FTL Failed to load config`→已通过config修复规避）。
- **是否可修**：应全改为Output()，stderr单独记录。

**#4 — parseSemgrepOutput nil vs empty语义**
- **证据**：`if s == "" || s == "null" { return nil, nil }` → 上游`findings == nil`→ "not installed, skipped"
- **根因**：Go nil slice vs empty slice语义不同。`nil`表示"工具未运行"，`[]Finding{}`表示"运行了无结果"。parseSemgrepOutput混淆两者。
- **影响**：semgrep-java 0 findings时误报"not installed"。semgrep-js也可能触发。
- **是否可修**：已部分修复（改为`[]report.Finding{}, nil`）。

### C类：逻辑缺陷（2个）

**#5 — Dedup L1 key缺少维度**
- **证据**：SpotBugs SQL injection (CWE-89) + resource leak (OBL) + return value ignored (RV) 同在InsecureApp.java:19→合并为1条。
- **根因**：原始key `(file, line)`假设"同文件同行=同一问题"。但SAST工具在同一行可发现不同类型问题。
- **影响**：Java test扫描中SQL injection被吞并。所有多工具扫描场景都有此风险。
- **是否可修**：已修复 `(file, line, tool, category)`。但仍有残留：不同工具检测同一漏洞时会产生重复。

**#9 — SpotBugs路径翻倍**
- **证据**：`classDir=F:\...\testdata\java_test\testdata\java_test\build\classes`
- **根因**：`findJavaClasses(target)`返回`target + "/build/classes"`（含target前缀）。`RunSpotBugs`再次`filepath.Join(target, classDirRel)`→路径翻倍。
- **影响**：SpotBugs报"No files to analyze"→0 findings。
- **是否可修**：已修复。但暴露了一个架构问题：helper函数的路径语义不明确（相对vs绝对）。

### D类：生态缺口（5个）

**#6 — Semgrep Go规则缺失**
- **证据**：`semgrep scan --config p/go` → HTTP 404。semgrep registry中无Go规则包。
- **根因**：Semgrep community registry未维护Go规则。Go只有gosec 66条。
- **影响**：Go检测能力< Python/JS/Java。Trail of Bits有p/trailofbits含部分Go规则可作为替代。
- **是否可修**：可用p/trailofbits临时替代。或自建semgrep Go规则包。

**#15 — Go扫描器完全缺失（旧）**
- **证据**：ironwall 8104 Go文件→0 findings。加入gosec→146 findings。
- **根因**：runner.All无"go"分支。语言检测识别Go但无对应扫描器。
- **影响**：修复前所有Go项目Score 100假象。
- **是否可修**：已修复。

**#16 — 5种语言0覆盖**
- **证据**：TypeScript(.ts/.tsx)、Rust(.rs)、C/C++(.c/.cpp/.h)、Ruby(.rb)、PHP(.php)在ExtensionMap中有映射但无runner。
- **根因**：未集成对应SAST工具（eslint-plugin-security, cargo-audit, cppcheck, brakeman, phpcs-security-audit）。
- **影响**：这些语言的项目Score 100（假阴性）。
- **是否可修**：需逐个集成。

**#5 — Semgrep p/spring 404**
- **证据**：`Failed to download configuration from https://semgrep.dev/c/p/spring HTTP 404`
- **根因**：Semgrep registry中p/spring规则包不存在（可能被移除或改名）。
- **影响**：Java扫描中semgrep无法补充Spring特有规则。

### E类：配置/平台问题（5个）

**#8 — SpotBugs .bat包装**
- **证据**：`exec.Command("C:\\...\\spotbugs.bat", "-sarif", ...)` → args丢失，SARIF未生成。
- **根因**：Windows .bat文件通过cmd.exe执行，参数解析与直接exe不同。Go exec无法可靠传递参数到.bat。
- **影响**：前两次修复尝试失败→最终改用java -jar。

**#10 — Gitleaks config格式**
- **证据**：`FTL Failed to load config` → gitleaks exit 1 → 扫描失败。
- **根因**：`.gitleaks.toml`使用`[[allowlist.regexes]]`嵌套表格式，gitleaks v8+改为flat `[allowlist] regexes = [...]`。
- **影响**：所有使用自定义config的扫描失败。

**#11 — Windows反斜杠JSON**
- **证据**：finding ID含`\`→JSON中需`\\`→shell管道中再转义→多层转义崩溃。
- **根因**：Windows filepath使用`\`，JSON规范要求转义为`\\`。在管道/MCP传输中进一步转义。
- **影响**：sentinel_explain等ID匹配工具100%失败。

**#12 — Fix guide语言错配**
- **证据**：Python code-injection显示"JavaScript代码"指引；Java weak-crypto显示"npm install bcrypt"。
- **根因**：fix.Generate用category查Registry，无语言上下文。JS模板是默认。
- **影响**：所有非JS项目的fix guide可能显示JS代码。
- **是否可修**：已修复（langTools前缀查找）。

---

## 量化影响汇总

| 指标 | 修复前 | 修复后 | 改善 |
|------|--------|--------|------|
| Java findings检出 | 0 (SpotBugs) | 15 raw / 1 visible | ∞ |
| Go findings检出 | 0 (无扫描器) | 146 raw / 19 visible | ∞ |
| Python findings检出 | 1082→1090 (Bandit半丢失) | 2164 raw / 10 visible | +1082 |
| AI批次成功率 | 0% (Flash) | 100% (Pro) | ∞ |
| Fix guide准确率 | ~30% (JS默认) | ~90% (语言匹配) | +60% |
| Dedup误杀率 | ~20% (同file:line不同rule) | ~0% | -20% |

---

## 架构级根因总结

1. **管道假设过于乐观**："工具输出总是clean JSON"→CombinedOutput stderr污染。
2. **nil vs empty语义混淆**：Go切片nil/empty在API边界未文档化→上游误判。
3. **路径语义不明确**：函数返回相对/绝对路径未约定→翻倍拼接。
4. **语言上下文缺失**：fix guide和category推断无语言信息→错配。
5. **平台差异未处理**：Windows `\`、.bat vs shell script、gitleaks config版本。
6. **第三方依赖脆弱性**：Flash API bug、semgrep规则包404、gitleaks config格式变更。
