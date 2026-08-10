// Package runner wraps external SAST tools with a unified interface.
// Each tool → standardized []report.Finding slice.
package runner

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/FYFran/sentinel/internal/report"
)

// Runner wraps a single external tool.
//
// Return value contract — MUST be followed by every Run function:
//   nil findings + nil error  → tool not installed, silently skipped
//   []Finding{} + nil error   → tool ran successfully, zero findings
//   []Finding{} + non-nil err → tool ran but had non-fatal error (caller may log)
//   non-empty slice           → tool ran, findings returned
//
// Never return nil findings with a non-nil error — upstream treats nil as "skipped".
type Runner struct {
	Name string
	Run  func(target string) ([]report.Finding, error)
}

// All returns all runners for the given language.
func All(lang string) []Runner {
	var runners []Runner

	// Gitleaks — language-agnostic, always run
	runners = append(runners, Runner{Name: "gitleaks", Run: RunGitleaks})

	switch lang {
	case "javascript", "typescript", "js", "ts":
		runners = append(runners,
			Runner{Name: "semgrep-js", Run: RunSemgrepJS},
			Runner{Name: "semgrep-vibe", Run: RunSemgrepVibe},
			Runner{Name: "eslint-security", Run: RunESLintSecurity},
			Runner{Name: "hallucination-npm", Run: RunHallucinationCheck},
		)
	case "python", "py":
		runners = append(runners,
			Runner{Name: "bandit", Run: RunBandit},
			Runner{Name: "semgrep-python", Run: RunSemgrepPython},
			Runner{Name: "semgrep-python-vibe", Run: RunSemgrepPythonVibe},
			Runner{Name: "hallucination-pypi", Run: RunPyPIHallucinationCheck},
		)
	case "java":
		runners = append(runners,
			Runner{Name: "semgrep-java", Run: RunSemgrepJava},
			Runner{Name: "spotbugs", Run: RunSpotBugs},
		)
	case "go":
		runners = append(runners,
			Runner{Name: "gosec", Run: RunGosec},
			Runner{Name: "semgrep-trailofbits", Run: RunSemgrepTrailOfBits},
		)
	case "rust", "rs":
		runners = append(runners,
			Runner{Name: "cargo-audit", Run: RunCargoAudit},
		)
	case "c", "cpp", "c++", "cxx":
		runners = append(runners,
			Runner{Name: "cppcheck", Run: RunCppcheck},
			Runner{Name: "semgrep-c", Run: RunSemgrepC},
		)
	case "ruby", "rb":
		runners = append(runners,
			Runner{Name: "brakeman", Run: RunBrakeman},
			Runner{Name: "semgrep-ruby", Run: RunSemgrepRuby},
		)
	case "php":
		runners = append(runners,
			Runner{Name: "semgrep-php", Run: RunSemgrepPHP},
			Runner{Name: "composer-audit", Run: RunComposerAudit},
		)
	}

	return runners
}

// ── Shared helpers ──

// runSemgrep executes semgrep with given args and parses JSON output.
// Uses Output() (stdout only) to prevent stderr warnings from corrupting JSON.
// Times out after 60s to prevent hangs in CI.
// Returns parsed findings; caller must set .Tool field on each finding.
func runSemgrep(args ...string) ([]report.Finding, error) {
	// Inject stability flags after "scan" to prevent hangs on Windows.
	// --timeout 30: per-file timeout; --jobs 1: single-thread to avoid multi-process hangs;
	// --max-memory 1024: cap at 1GB; --max-target-bytes 500000: skip files >500KB.
	stabilityFlags := []string{"--timeout", "30", "--jobs", "1", "--max-memory", "1024", "--max-target-bytes", "500000"}
	safeArgs := make([]string, 0, len(args)+len(stabilityFlags))
	safeArgs = append(safeArgs, args[0]) // "scan"
	safeArgs = append(safeArgs, stabilityFlags...)
	safeArgs = append(safeArgs, args[1:]...)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Auto-copy .semgrepignore template to target directory if not present.
	target := safeArgs[len(safeArgs)-1]
	ensureSemgrepIgnore(target)

	cmd := exec.CommandContext(ctx, "semgrep", safeArgs...)
	cmd.Env = append(os.Environ(), "PYTHONUTF8=1", "PYTHONIOENCODING=utf-8")
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return []report.Finding{}, fmt.Errorf("semgrep: timed out after 60s")
	}
	if err != nil && len(out) == 0 {
		return []report.Finding{}, fmt.Errorf("semgrep: %w", err)
	}
	if len(out) == 0 {
		return []report.Finding{}, nil
	}
	return parseSemgrepOutput(out)
}

func runCmd(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s: %w", name, err)
	}
	return strings.TrimSpace(string(out)), nil
}

func runCmdInDir(dir, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// toolPath resolves the executable path for a tool, checking PATH + common locations.
// Returns "" if not found.
func toolPath(name string) string {
	// 1. Check PATH
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	// 2. Check common install locations
	for _, p := range toolExtraPaths(name) {
		if fileExists(p) {
			return p
		}
	}
	// 3. Try running with --version
	cmd := exec.Command(name, "--version")
	if err := cmd.Run(); err == nil {
		return name
	}
	return ""
}

func toolAvailable(name string) bool {
	return toolPath(name) != ""
}

// ToolAvailableForTest exports toolAvailable for testing.
func ToolAvailableForTest(name string) bool {
	return toolAvailable(name)
}

func toolExtraPaths(name string) []string {
	switch name {
	case "spotbugs":
		return []string{
			`C:\tools\spotbugs-4.9.3\bin\spotbugs`,
			`C:\tools\spotbugs-4.9.3\bin\spotbugs.bat`,
			`C:\tools\spotbugs\bin\spotbugs`,
		}
	}
	return nil
}

// semgrepCmd creates an exec.Cmd for semgrep with UTF-8 encoding.
// Chinese Windows defaults to GBK which breaks Unicode in YAML rules.
func semgrepCmd(args ...string) *exec.Cmd {
	cmd := exec.Command("semgrep", args...)
	cmd.Env = append(os.Environ(), "PYTHONUTF8=1", "PYTHONIOENCODING=utf-8")
	return cmd
}

func safeHeadStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// semgrepignoreContent is the default .semgrepignore template written to the target
// directory before scanning if no .semgrepignore exists there.
const semgrepignoreContent = `# Sentinel — auto-generated .semgrepignore
# Excludes dependencies, build artifacts, and caches from semgrep scanning.

# Dependencies
node_modules/
vendor/

# VCS
.git/
.svn/

# Build outputs
dist/
build/
.next/
.nuxt/
target/

# Python
__pycache__/
*.pyc
*.pyo
.pytest_cache/
.tox/
.venv/
venv/

# IDE
.idea/
.vscode/

# Minified / bundled
*.min.js
*.min.css
*.bundle.js
*.bundle.css
*.map

# Misc
coverage/
.nyc_output/
*.log
*.lock
`

// ensureSemgrepIgnore copies the template .semgrepignore to the target directory
// if no .semgrepignore already exists there. Errors are silently ignored —
// a missing ignore file degrades gracefully (semgrep just scans more files).
func ensureSemgrepIgnore(target string) {
	ignorePath := filepath.Join(target, ".semgrepignore")
	if _, err := os.Stat(ignorePath); err == nil {
		return // already exists
	}
	os.WriteFile(ignorePath, []byte(semgrepignoreContent), 0644)
}

// normPath normalizes file paths to use forward slashes (for JSON compatibility).
func normPath(p string) string {
	return strings.ReplaceAll(p, "\\", "/")
}

// stripBOM removes UTF-8 BOM from raw bytes (Windows console output artifact).
func stripBOM(raw []byte) []byte {
	if len(raw) >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF {
		return raw[3:]
	}
	return raw
}

// newFinding creates a report.Finding with consistent defaults.
func newFinding(tool, severity, cwe, file, message string, line int, code, category string) report.Finding {
	return report.Finding{
		Tool:       tool,
		Severity:   report.Severity(severity),
		CWE:        cwe,
		FilePath:   file,
		File:       file,
		Line:       fmt.Sprintf("%d", line),
		LineNumber: line,
		Message:    message,
		Code:       code,
		Category:   category,
		Confidence: report.ConfidenceNeedsReview,
	}
}
