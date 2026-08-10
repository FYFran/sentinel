package dedup

import "strings"

// cweParent maps a CWE ID (without "CWE-" prefix) to its immediate parent.
// Source: MITRE CWE v4.15.
var cweParent = map[string]string{
	// Injection family
	"89":  "943", "943": "74",
	"79": "74", "78": "74", "88": "74", "77": "74",
	"91": "74", "94": "74", "95": "74",
	// Auth/access control
	"287": "284", "288": "287", "306": "284",
	"862": "284", "863": "284",
	// Information exposure
	"200": "668", "201": "200", "209": "200",
	"532": "200", "312": "200", "798": "200",
	// Resource
	"400": "770", "770": "664",
	// Crypto
	"327": "310", "328": "327", "338": "330",
}

// cweIsRelated checks if two CWEs have a parent-child relationship.
func cweIsRelated(a, b string) bool {
	ka := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(a)), "CWE-")
	kb := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(b)), "CWE-")
	if ka == kb {
		return true
	}
	// Check if either is parent of the other
	if parent, ok := cweParent[ka]; ok && parent == kb {
		return true
	}
	if parent, ok := cweParent[kb]; ok && parent == ka {
		return true
	}
	// Check grandparent
	if parent, ok := cweParent[ka]; ok {
		if grandparent, ok2 := cweParent[parent]; ok2 && grandparent == kb {
			return true
		}
	}
	if parent, ok := cweParent[kb]; ok {
		if grandparent, ok2 := cweParent[parent]; ok2 && grandparent == ka {
			return true
		}
	}
	return false
}

// cweMostSpecific returns the most specific (deepest in tree) CWE from a list.
func cweMostSpecific(cwes []string) string {
	if len(cwes) == 0 {
		return ""
	}
	if len(cwes) == 1 {
		return cwes[0]
	}

	best := cwes[0]
	bestDepth := cweDepth(best)
	for _, c := range cwes[1:] {
		d := cweDepth(c)
		if d > bestDepth {
			best = c
			bestDepth = d
		}
	}
	return best
}

func cweDepth(cwe string) int {
	depth := 0
	key := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(cwe)), "CWE-")
	for {
		parent, ok := cweParent[key]
		if !ok {
			break
		}
		depth++
		key = parent
	}
	return depth
}
