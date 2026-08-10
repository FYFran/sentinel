package dedup

import (
	"math"
	"strings"
	"unicode"
)

// TfidfVectorizer computes TF-IDF vectors for short text documents.
// Pure Go — zero external dependencies.
type TfidfVectorizer struct {
	idf map[string]float64
}

func (v *TfidfVectorizer) Fit(docs []string) {
	v.idf = make(map[string]float64)
	df := make(map[string]int)
	n := float64(len(docs))
	if n == 0 {
		return
	}

	for _, doc := range docs {
		terms := tokenize(doc)
		seen := make(map[string]bool)
		for _, t := range terms {
			if !seen[t] {
				df[t]++
				seen[t] = true
			}
		}
	}

	for term, count := range df {
		v.idf[term] = math.Log(1 + n/float64(count))
	}
}

func (v *TfidfVectorizer) Vector(doc string) map[string]float64 {
	terms := tokenize(doc)
	tf := make(map[string]float64)
	for _, t := range terms {
		tf[t]++
	}
	// Normalize
	total := float64(len(terms))
	for t := range tf {
		tf[t] /= total
	}
	vec := make(map[string]float64, len(tf))
	for t, f := range tf {
		if idf, ok := v.idf[t]; ok {
			vec[t] = f * idf
		}
	}
	return vec
}

// CosineSimilarity computes cosine similarity between two TF-IDF vectors.
func CosineSimilarity(a, b map[string]float64) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	var dot, normA, normB float64
	for k, v := range a {
		normA += v * v
		if v2, ok := b[k]; ok {
			dot += v * v2
		}
	}
	for _, v := range b {
		normB += v * v
	}
	if normA == 0 || normB == 0 {
		return 0
	}
	return dot / (math.Sqrt(normA) * math.Sqrt(normB))
}

func tokenize(s string) []string {
	s = strings.ToLower(s)
	var tokens []string
	current := strings.Builder{}
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-' {
			current.WriteRune(r)
		} else {
			if current.Len() > 0 {
				term := current.String()
				if len(term) >= 2 {
					tokens = append(tokens, term)
				}
				current.Reset()
			}
		}
	}
	if current.Len() > 0 {
		term := current.String()
		if len(term) >= 2 {
			tokens = append(tokens, term)
		}
	}
	return tokens
}

func buildTfidfText(title, message, category string) string {
	return strings.ToLower(title + " " + message + " " + category)
}
