// Package report: score history tracking and trends.
// Tracks individual issue state across scans for before/after comparison.
package report

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// TrendPoint is a single historical data point.
type TrendPoint struct {
	Timestamp int64        `json:"timestamp"`
	Score     int          `json:"score"`
	Findings  int          `json:"findings"`
	Language  string       `json:"language"`
	Target    string       `json:"target"`
	Issues    []IssueState `json:"issues"` // per-finding state for comparison
}

// IssueState records a single finding's status in a scan.
type IssueState struct {
	ID       string `json:"id"`       // finding unique hash
	Title    string `json:"title"`    // human-readable title
	Severity string `json:"severity"` // CRITICAL/HIGH/MEDIUM/LOW/INFO
	Status   string `json:"status"`   // "new" | "fixed" | "still_open" | "regressed"
}

// TrendHistory stores multiple scan results over time.
type TrendHistory struct {
	Project string       `json:"project"`
	Points  []TrendPoint `json:"points"`
}

// DiffResult summarizes changes between two scans.
type DiffResult struct {
	Fixed    []IssueState `json:"fixed"`
	StillOpen []IssueState `json:"still_open"`
	New      []IssueState `json:"new"`
	Regressed []IssueState `json:"regressed"`
	ScoreDelta int         `json:"score_delta"`
	PrevScore  int         `json:"prev_score"`
	CurrScore  int         `json:"curr_score"`
}

// FindingHash generates a stable hash for a finding to track across scans.
func FindingHash(f *Finding) string {
	raw := fmt.Sprintf("%s|%s|%d|%s", f.Tool, f.FilePath, f.LineNumber, f.Category)
	h := sha256.Sum256([]byte(raw))
	return fmt.Sprintf("%x", h[:12])
}

// trendFilePath returns the path for trend history storage.
func trendFilePath(target string) string {
	cacheDir, _ := os.UserCacheDir()
	dir := filepath.Join(cacheDir, "sentinel", "trends")
	os.MkdirAll(dir, 0755)
	safe := filepath.Base(target)
	if safe == "." || safe == "" {
		safe = "root"
	}
	return filepath.Join(dir, safe+".json")
}

// SaveTrend saves a scan result to the trend history.
func SaveTrend(result *ScanResult) {
	path := trendFilePath(result.Target)

	var history TrendHistory
	history.Project = result.Target

	data, err := os.ReadFile(path)
	if err == nil {
		json.Unmarshal(data, &history)
	}

	// Build issue states from current findings
	issues := make([]IssueState, len(result.Findings))
	for i, f := range result.Findings {
		issues[i] = IssueState{
			ID:       FindingHash(&f),
			Title:    f.Title,
			Severity: string(f.Severity),
			Status:   "new", // baseline; comparison fills in diff
		}
	}

	point := TrendPoint{
		Timestamp: time.Now().Unix(),
		Score:     result.Score,
		Findings:  len(result.Findings),
		Language:  result.Language,
		Target:    result.Target,
		Issues:    issues,
	}
	history.Points = append(history.Points, point)

	// Keep last 50 entries
	if len(history.Points) > 50 {
		history.Points = history.Points[len(history.Points)-50:]
	}

	data, _ = json.MarshalIndent(history, "", "  ")
	os.WriteFile(path, data, 0644)
}

// LoadTrend loads trend history for a project.
func LoadTrend(target string) *TrendHistory {
	path := trendFilePath(target)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var history TrendHistory
	if err := json.Unmarshal(data, &history); err != nil {
		return nil
	}
	return &history
}

// CompareScans returns a diff between the current findings and the last scan.
func CompareScans(current []Finding, prev *TrendHistory) *DiffResult {
	if prev == nil || len(prev.Points) == 0 {
		return nil
	}

	lastPoint := prev.Points[len(prev.Points)-1]
	if len(lastPoint.Issues) == 0 {
		return nil
	}

	// Build maps for comparison
	prevMap := make(map[string]IssueState)
	for _, iss := range lastPoint.Issues {
		prevMap[iss.ID] = iss
	}

	currMap := make(map[string]IssueState)
	for _, f := range current {
		hash := FindingHash(&f)
		currMap[hash] = IssueState{
			ID:       hash,
			Title:    f.Title,
			Severity: string(f.Severity),
		}
	}

	diff := &DiffResult{
		PrevScore: lastPoint.Score,
		CurrScore: 0, // filled by caller
	}

	// Find fixed: was in prev, not in current
	for id, iss := range prevMap {
		if _, ok := currMap[id]; !ok {
			iss.Status = "fixed"
			diff.Fixed = append(diff.Fixed, iss)
		}
	}

	// Find still_open: in both
	for id, currIss := range currMap {
		if prevIss, ok := prevMap[id]; ok {
			currIss.Status = "still_open"
			diff.StillOpen = append(diff.StillOpen, currIss)
			_ = prevIss
		}
	}

	// Find new: in current, not in prev
	for id, currIss := range currMap {
		if _, ok := prevMap[id]; !ok {
			currIss.Status = "new"
			diff.New = append(diff.New, currIss)
		}
	}

	// Sort each group by severity
	for _, group := range [][]IssueState{diff.Fixed, diff.StillOpen, diff.New} {
		sort.Slice(group, func(i, j int) bool {
			return severityRank(group[i].Severity) < severityRank(group[j].Severity)
		})
	}

	return diff
}

// DiffSummary returns a multi-line summary of the diff.
func (d *DiffResult) DiffSummary() string {
	if d == nil {
		return ""
	}

	var lines []string
	lines = append(lines, "📊 扫描变化对比")

	if len(d.Fixed) > 0 {
		lines = append(lines, fmt.Sprintf("  ✅ 已修复（%d 项）", len(d.Fixed)))
		for _, iss := range d.Fixed {
			lines = append(lines, fmt.Sprintf("     ▸ %s（上次 %s）", iss.Title, iss.Severity))
		}
	}

	if len(d.StillOpen) > 0 {
		lines = append(lines, fmt.Sprintf("  ⚠️ 仍存在（%d 项）", len(d.StillOpen)))
		for _, iss := range d.StillOpen {
			lines = append(lines, fmt.Sprintf("     ▸ %s（%s）", iss.Title, iss.Severity))
		}
	}

	if len(d.New) > 0 {
		lines = append(lines, fmt.Sprintf("  🆕 新增发现（%d 项）", len(d.New)))
		for _, iss := range d.New {
			lines = append(lines, fmt.Sprintf("     ▸ %s（%s）", iss.Title, iss.Severity))
		}
	}

	if len(d.Regressed) > 0 {
		lines = append(lines, fmt.Sprintf("  🔁 回归（%d 项）", len(d.Regressed)))
		for _, iss := range d.Regressed {
			lines = append(lines, fmt.Sprintf("     ▸ %s（%s）", iss.Title, iss.Severity))
		}
	}

	if len(d.Fixed)+len(d.StillOpen)+len(d.New)+len(d.Regressed) == 0 {
		lines = append(lines, "  — 无变化")
	}

	return joinLines(lines)
}

func severityRank(s string) int {
	switch s {
	case "CRITICAL":
		return 0
	case "HIGH":
		return 1
	case "MEDIUM":
		return 2
	case "LOW":
		return 3
	default:
		return 4
	}
}

func joinLines(lines []string) string {
	result := ""
	for _, l := range lines {
		result += l + "\n"
	}
	return result
}

// ── Legacy helpers ──

// TrendSummary computes trend statistics from history.
func (h *TrendHistory) TrendSummary() string {
	if len(h.Points) < 2 {
		return "暂无足够趋势数据"
	}

	sort.Slice(h.Points, func(i, j int) bool {
		return h.Points[i].Timestamp < h.Points[j].Timestamp
	})

	first := h.Points[0]
	last := h.Points[len(h.Points)-1]
	delta := last.Score - first.Score

	highScore := 0
	lowScore := 100
	for _, p := range h.Points {
		if p.Score > highScore {
			highScore = p.Score
		}
		if p.Score < lowScore {
			lowScore = p.Score
		}
	}

	var direction string
	switch {
	case delta > 0:
		direction = fmt.Sprintf("↑ 改善 +%d", delta)
	case delta < 0:
		direction = fmt.Sprintf("↓ 恶化 %d", delta)
	default:
		direction = "→ 持平"
	}

	return fmt.Sprintf(
		"%d次扫描 | %s → %s (%s) | 最高%d 最低%d | 趋势: %s",
		len(h.Points),
		firstTimeStr(first.Timestamp),
		lastTimeStr(last.Timestamp),
		direction,
		highScore, lowScore,
		direction,
	)
}

func firstTimeStr(ts int64) string {
	return time.Unix(ts, 0).Format("01-02")
}

func lastTimeStr(ts int64) string {
	return time.Unix(ts, 0).Format("01-02")
}
