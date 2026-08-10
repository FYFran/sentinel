// Package runner: hallucination detector for npm packages.
package runner

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/FYFran/sentinel/internal/report"
)

// RunHallucinationCheck verifies that dependencies in package.json exist on npm.
func RunHallucinationCheck(target string) ([]report.Finding, error) {
	pkgPath := filepath.Join(target, "package.json")
	if _, err := os.Stat(pkgPath); os.IsNotExist(err) {
		return nil, nil // No package.json, skip
	}

	data, err := os.ReadFile(pkgPath)
	if err != nil {
		return nil, fmt.Errorf("read package.json: %w", err)
	}

	var pkg PackageJSON
	if err := json.Unmarshal(data, &pkg); err != nil {
		return nil, fmt.Errorf("parse package.json: %w", err)
	}

	// Collect all dependency names
	deps := make(map[string]string) // name → version
	for name, ver := range pkg.Dependencies {
		deps[name] = ver
	}
	for name, ver := range pkg.DevDependencies {
		deps[name] = ver
	}

	if len(deps) == 0 {
		return nil, nil
	}

	var findings []report.Finding

	// Check each package against npm registry
	client := &http.Client{Timeout: 10 * time.Second}
	for name, ver := range deps {
		if isLikelyReal(name) {
			continue // Skip well-known packages for speed
		}

		exists, err := checkNPMPackage(client, name)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[hallucination] npm check %s: %v\n", name, err)
			continue
		}
		if !exists {
			findings = append(findings, report.Finding{
				ID:          fmt.Sprintf("hallucination-%s", name),
				Tool:        "sentinel-hallucination",
				Severity:    report.SevHigh,
				Category:    "hallucination-package",
				Title:       fmt.Sprintf("幻觉依赖包: %s", name),
				FilePath:    pkgPath,
				File:        pkgPath,
				LineNumber:  0,
				Line:        "0",
				Message:     fmt.Sprintf("依赖 %s@%s 在 npm registry 中不存在——这可能是 AI 幻觉出来的包名。使用不存在的包可能导致供应链攻击（有人抢注这个名字并植入恶意代码）。", name, ver),
				CWE:         "CWE-1104",
				Confidence:  report.ConfidenceConfirmed,
			})
		}
	}

	return findings, nil
}

// PackageJSON represents a minimal package.json.
type PackageJSON struct {
	Dependencies    map[string]string `json:"dependencies"`
	DevDependencies map[string]string `json:"devDependencies"`
}

// isLikelyReal skips well-known packages to avoid unnecessary API calls.
func isLikelyReal(name string) bool {
	// Top 200 most popular npm packages — skip registry check
	known := map[string]bool{
		"react": true, "react-dom": true, "next": true, "vue": true, "angular": true,
		"express": true, "axios": true, "lodash": true, "typescript": true,
		"eslint": true, "prettier": true, "webpack": true, "vite": true,
		"tailwindcss": true, "bootstrap": true, "jquery": true, "d3": true,
		"prisma": true, "drizzle-orm": true, "mongoose": true, "pg": true,
		"jsonwebtoken": true, "bcrypt": true, "cors": true, "dotenv": true,
		"zod": true, "yup": true, "jest": true, "mocha": true, "chai": true,
		"aws-sdk": true, "@aws-sdk/client-s3": true, "firebase": true,
		"supabase": true, "@supabase/supabase-js": true, "stripe": true,
		"@stripe/stripe-js": true, "nodemailer": true, "socket.io": true,
		"redux": true, "zustand": true, "react-query": true, "@tanstack/react-query": true,
		"swr": true, "framer-motion": true, "three": true, "chart.js": true,
		"dayjs": true, "date-fns": true, "moment": true, "uuid": true,
		"commander": true, "yargs": true, "chalk": true, "ora": true,
		"inquirer": true, "glob": true, "fs-extra": true, "rimraf": true,
		"semver": true, "marked": true, "highlight.js": true, "prismjs": true,
		"sass": true, "less": true, "postcss": true, "autoprefixer": true,
		"ts-node": true, "tsx": true, "nodemon": true, "pm2": true,
		"multer": true, "passport": true, "helmet": true, "morgan": true,
		"compression": true, "cookie-parser": true, "body-parser": true,
		"react-router-dom": true, "react-hook-form": true, "formik": true,
		"@prisma/client": true, "better-sqlite3": true, "mysql2": true,
		"sharp": true, "puppeteer": true, "playwright": true, "cheerio": true,
		"ws": true, "graphql": true, "@apollo/client": true, "apollo-server": true,
		"openai": true, "langchain": true, "@anthropic-ai/sdk": true,
		"next-auth": true, "@auth/core": true, "bcryptjs": true,
	}
	if known[name] {
		return true
	}
	// Scoped packages (@org/name) with known orgs
	if strings.HasPrefix(name, "@types/") || strings.HasPrefix(name, "@next/") ||
		strings.HasPrefix(name, "@vercel/") || strings.HasPrefix(name, "@radix-ui/") ||
		strings.HasPrefix(name, "@headlessui/") || strings.HasPrefix(name, "@heroicons/") ||
		strings.HasPrefix(name, "@shadcn/") || strings.HasPrefix(name, "@trpc/") {
		return true
	}
	return false
}

// checkNPMPackage verifies a package exists on the npm registry.
func checkNPMPackage(client *http.Client, name string) (bool, error) {
	url := fmt.Sprintf("https://registry.npmjs.org/%s", strings.TrimPrefix(name, "@"))
	resp, err := client.Head(url)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()

	// 200 = exists, 404 = not found
	return resp.StatusCode == 200, nil
}
