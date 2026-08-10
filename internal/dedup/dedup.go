// Package dedup provides a three-layer deduplication engine for SAST findings.
// Language-agnostic — adapted from ironwall.
//
// L1: Exact match (file + line) → composite finding
// L2: CWE ontology tree → parent-child → pick most specific
// L3: TF-IDF semantic similarity > 0.85 + same file → merge
package dedup

import (
	"fmt"
	"strings"

	"github.com/FYFran/sentinel/internal/report"
)

// ThreeLayerDedup runs the multi-layer deduplication pipeline.
func ThreeLayerDedup(findings []report.Finding) []report.Finding {
	if len(findings) <= 1 {
		return findings
	}
	findings = dedupL1(findings)
	findings = dedupL2(findings)
	findings = dedupCrossToolCWE(findings)
	findings = dedupL3(findings)
	return findings
}

// L1: Exact match by (file, line, tool, category) — separate rules on same line stay distinct.
func dedupL1(findings []report.Finding) []report.Finding {
	type key struct {
		file     string
		line     int
		tool     string
		category string
	}
	groups := make(map[key][]report.Finding)

	for _, f := range findings {
		k := key{file: resolveFile(&f), line: f.LineNumber, tool: f.Tool, category: f.Category}
		groups[k] = append(groups[k], f)
	}

	var result []report.Finding
	for k, group := range groups {
		if len(group) == 1 {
			result = append(result, group[0])
			continue
		}
		merged := mergeFindings(group, "L1", fmt.Sprintf("exact match at %s:%d [%s/%s]", k.file, k.line, k.tool, k.category))
		result = append(result, merged)
	}
	return result
}

// L2: CWE ontology tree at same (file, line, tool) — CWE-relation merges within same tool.
func dedupL2(findings []report.Finding) []report.Finding {
	type key struct {
		file string
		line int
		tool string
	}
	groups := make(map[key][]report.Finding)

	for _, f := range findings {
		k := key{file: resolveFile(&f), line: f.LineNumber, tool: f.Tool}
		groups[k] = append(groups[k], f)
	}

	var result []report.Finding
	for _, group := range groups {
		if len(group) <= 1 {
			result = append(result, group[0])
			continue
		}

		merged := false
		for i := 0; i < len(group); i++ {
			for j := i + 1; j < len(group); j++ {
				cweA := group[i].CWE
				cweB := group[j].CWE
				if cweA != "" && cweB != "" && cweIsRelated(cweA, cweB) {
					pair := []report.Finding{group[i], group[j]}
					mergedF := mergeFindings(pair, "L2", fmt.Sprintf("CWE %s and %s related", cweA, cweB))
					result = append(result, mergedF)
					for k, f := range group {
						if k != i && k != j {
							result = append(result, f)
						}
					}
					merged = true
					break
				}
			}
			if merged {
				break
			}
		}
		if !merged {
			for _, f := range group {
				result = append(result, f)
			}
		}
	}
	return result
}

// dedupCrossToolCWE merges findings from different tools that detect the same CWE
// at the same file + line. Example: gosec G501 + semgrep trailofbits both report weak crypto
// on the same file:line — merge into one finding listing both tools.
func dedupCrossToolCWE(findings []report.Finding) []report.Finding {
	// Group by (file, line, CWE) — only merge when CWE is non-empty
	type key struct {
		file string
		line int
		cwe  string
	}
	groups := make(map[key][]report.Finding)

	for _, f := range findings {
		if f.CWE == "" {
			continue // skip findings without CWE — can't reliably cross-tool merge
		}
		k := key{file: resolveFile(&f), line: f.LineNumber, cwe: f.CWE}
		groups[k] = append(groups[k], f)
	}

	// Track merged indices
	merged := make(map[int]bool)
	var result []report.Finding

	for _, group := range groups {
		if len(group) <= 1 {
			continue // no cross-tool duplication for this CWE
		}

		// Check if different tools are involved
		tools := make(map[string]bool)
		for _, f := range group {
			tools[f.Tool] = true
		}
		if len(tools) <= 1 {
			continue // same tool — already handled by L1/L2
		}

		// Merge cross-tool findings and mark originals as merged
		mergedF := mergeFindings(group, "L2.5", fmt.Sprintf("cross-tool CWE %s at %s:%d", group[0].CWE, resolveFile(&group[0]), group[0].LineNumber))
		result = append(result, mergedF)

		for _, f := range group {
			for i, orig := range findings {
				if orig.ID == f.ID {
					merged[i] = true
					break
				}
			}
		}
	}

	// Add non-merged findings
	for i, f := range findings {
		if !merged[i] {
			result = append(result, f)
		}
	}

	return result
}

// L3: TF-IDF semantic similarity
func dedupL3(findings []report.Finding) []report.Finding {
	if len(findings) <= 1 {
		return findings
	}

	docs := make([]string, len(findings))
	for i, f := range findings {
		docs[i] = buildTfidfText(f.Title, f.Message, f.Category)
	}

	v := &TfidfVectorizer{}
	v.Fit(docs)

	vectors := make([]map[string]float64, len(findings))
	for i, doc := range docs {
		vectors[i] = v.Vector(doc)
	}

	merged := make([]bool, len(findings))
	var result []report.Finding

	for i := 0; i < len(findings); i++ {
		if merged[i] {
			continue
		}
		fileI := resolveFile(&findings[i])
		group := []report.Finding{findings[i]}

		for j := i + 1; j < len(findings); j++ {
			if merged[j] {
				continue
			}
			fileJ := resolveFile(&findings[j])
			if fileI != fileJ {
				continue
			}
			sim := CosineSimilarity(vectors[i], vectors[j])
			if sim > 0.85 {
				group = append(group, findings[j])
				merged[j] = true
			}
		}

		if len(group) > 1 {
			mergedF := mergeFindings(group, "L3", fmt.Sprintf("TF-IDF cosine > 0.85 in %s", fileI))
			result = append(result, mergedF)
		} else {
			result = append(result, findings[i])
		}
		merged[i] = true
	}
	return result
}

// Helpers

func resolveFile(f *report.Finding) string {
	if f.FilePath != "" {
		return f.FilePath
	}
	return f.File
}

func mergeFindings(group []report.Finding, layer, reason string) report.Finding {
	if len(group) == 0 {
		return report.Finding{}
	}
	if len(group) == 1 {
		return group[0]
	}

	merged := group[0]
	cweSet := make(map[string]bool)
	toolSet := map[string]bool{merged.Tool: true}
	var msgs []string

	if merged.CWE != "" {
		cweSet[merged.CWE] = true
	}
	if merged.Message != "" {
		msgs = append(msgs, fmt.Sprintf("[%s] %s", merged.Tool, merged.Message))
	}

	for _, f := range group[1:] {
		if f.CWE != "" {
			cweSet[f.CWE] = true
		}
		toolSet[f.Tool] = true
		if f.Message != "" && f.Message != merged.Message {
			msgs = append(msgs, fmt.Sprintf("[%s] %s", f.Tool, f.Message))
		}
		if sevOrder(f.Severity) < sevOrder(merged.Severity) {
			merged.Severity = f.Severity
			merged.Message = f.Message
		}
		if f.Confidence == report.ConfidenceConfirmed {
			merged.Confidence = report.ConfidenceConfirmed
		}
	}

	cwes := make([]string, 0, len(cweSet))
	for c := range cweSet {
		cwes = append(cwes, c)
	}
	merged.CWE = cweMostSpecific(cwes)

	tools := make([]string, 0, len(toolSet))
	for t := range toolSet {
		tools = append(tools, t)
	}
	merged.Message = fmt.Sprintf("[dedup:%s] %s | tools: %s | CWEs: %s",
		layer, reason, strings.Join(tools, ","), strings.Join(cwes, ","))

	return merged
}

func sevOrder(s report.Severity) int {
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
