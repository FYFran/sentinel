package runner

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/FYFran/sentinel/internal/report"
)

// RunPyPIHallucinationCheck verifies that dependencies in requirements.txt
// or pyproject.toml exist on PyPI.
func RunPyPIHallucinationCheck(target string) ([]report.Finding, error) {
	deps := readPythonDeps(target)
	if len(deps) == 0 {
		return nil, nil
	}

	client := &http.Client{Timeout: 10 * time.Second}
	var findings []report.Finding

	for _, dep := range deps {
		if isKnownPypiPkg(dep) {
			continue
		}
		exists, err := checkPyPIPackage(client, dep)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[hallucination] pypi check %s: %v\n", dep, err)
			continue
		}
		if !exists {
			findings = append(findings, report.Finding{
				ID:         fmt.Sprintf("hallucination-pypi-%s", dep),
				Tool:       "sentinel-hallucination",
				Severity:   report.SevHigh,
				Category:   "hallucination-package",
				Title:      fmt.Sprintf("幻觉依赖包(pypi): %s", dep),
				FilePath:   "requirements.txt",
				File:       "requirements.txt",
				LineNumber: 0,
				Line:       "0",
				Message:    fmt.Sprintf("Python 依赖 %s 在 PyPI 中不存在——可能是 AI 幻觉出来的包名。使用不存在的包可能导致供应链攻击（有人抢注这个名字并植入恶意代码）。", dep),
				CWE:        "CWE-1104",
				Confidence: report.ConfidenceConfirmed,
			})
		}
	}
	return findings, nil
}

// readPythonDeps reads dependencies from requirements.txt and pyproject.toml.
func readPythonDeps(target string) []string {
	var deps []string

	// requirements.txt
	reqPath := filepath.Join(target, "requirements.txt")
	if data, err := os.ReadFile(reqPath); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
				continue
			}
			// Extract package name (strip version, extras, etc.)
			pkg := extractPyPIPkgName(line)
			if pkg != "" {
				deps = append(deps, pkg)
			}
		}
	}

	// pyproject.toml — simple line parsing for dependencies
	pyPath := filepath.Join(target, "pyproject.toml")
	if data, err := os.ReadFile(pyPath); err == nil {
		inDeps := false
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "[") && strings.Contains(line, "dependencies") {
				inDeps = true
				continue
			}
			if strings.HasPrefix(line, "[") {
				inDeps = false
				continue
			}
			if inDeps && line != "" && !strings.HasPrefix(line, "#") {
				pkg := extractPyPIPkgName(strings.TrimLeft(line, "\"' "))
				if pkg != "" {
					deps = append(deps, pkg)
				}
			}
		}
	}

	return deps
}

func extractPyPIPkgName(spec string) string {
	// Strip version specifiers: flask==2.0, flask>=1.0, flask~=1.0, flask[extra]
	name := strings.SplitN(spec, "==", 2)[0]
	name = strings.SplitN(name, ">=", 2)[0]
	name = strings.SplitN(name, "<=", 2)[0]
	name = strings.SplitN(name, "~=", 2)[0]
	name = strings.SplitN(name, "!=", 2)[0]
	name = strings.SplitN(name, ">", 2)[0]
	name = strings.SplitN(name, "<", 2)[0]
	name = strings.SplitN(name, "[", 2)[0]
	return strings.TrimSpace(strings.ToLower(name))
}

func isKnownPypiPkg(name string) bool {
	known := map[string]bool{
		"flask": true, "django": true, "fastapi": true, "numpy": true,
		"pandas": true, "requests": true, "scipy": true, "matplotlib": true,
		"pytest": true, "sqlalchemy": true, "pydantic": true, "click": true,
		"jinja2": true, "pillow": true, "redis": true, "celery": true,
		"gunicorn": true, "uvicorn": true, "boto3": true, "botocore": true,
		"black": true, "isort": true, "flake8": true, "mypy": true,
		"pre-commit": true, "pylint": true, "coverage": true, "tox": true,
		"setuptools": true, "wheel": true, "pip": true, "virtualenv": true,
		"beautifulsoup4": true, "lxml": true, "scrapy": true, "selenium": true,
		"opencv-python": true, "torch": true, "tensorflow": true, "scikit-learn": true,
		"transformers": true, "openai": true, "langchain": true, "anthropic": true,
		"psycopg2": true, "psycopg2-binary": true, "pymysql": true, "cryptography": true,
		"bcrypt": true, "pyjwt": true, "passlib": true, "python-jose": true,
		"alembic": true, "marshmallow": true, "wtforms": true, "colander": true,
		"aiohttp": true, "httpx": true, "websockets": true, "websocket-client": true,
		"dramatiq": true, "rq": true, "apscheduler": true, "schedule": true,
		"python-dotenv": true, "pyyaml": true, "toml": true, "json5": true,
		"rich": true, "tqdm": true, "loguru": true, "colorama": true,
		"typer": true, "fire": true, "argparse": true,
	}
	return known[name]
}

func checkPyPIPackage(client *http.Client, name string) (bool, error) {
	url := fmt.Sprintf("https://pypi.org/pypi/%s/json", name)
	resp, err := client.Head(url)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	return resp.StatusCode == 200, nil
}
