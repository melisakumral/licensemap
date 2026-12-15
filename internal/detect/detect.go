// Package detect identifies the license in the text of a license file. It
// looks for an SPDX-License-Identifier tag first, then for the title or
// opening grant that names a license, and confirms or replaces that guess
// by comparing the normalized text with embedded reference texts.
package detect

import (
	"embed"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/melisakumral/licensemap/internal/spdx"
)

// Method says how a license was recognized.
type Method string

// Recognition methods, strongest first.
const (
	MethodTag        Method = "spdx-tag"
	MethodKeyPhrase  Method = "key-phrase"
	MethodSimilarity Method = "similarity"
)

// Match is the result of identifying one text.
type Match struct {
	License    string  `json:"license"` // SPDX expression
	Confidence float64 `json:"confidence"`
	Method     Method  `json:"method"`
	Similarity float64 `json:"similarity"` // against the reference text, 0 when none
}

// MinSimilarity is the lowest reference-text similarity accepted on its own,
// without a key phrase.
const MinSimilarity = 0.75

//go:embed templates/*.txt
var templateFS embed.FS

type reference struct {
	name   string // file base name, e.g. GPL-3.0
	grams  map[string]struct{}
	serves []string
}

// templateFor maps template names to the identifiers they stand for; the
// "-only" and "-or-later" forms share one text.
var templateFor = map[string][]string{
	"GPL-2.0":  {"GPL-2.0-only", "GPL-2.0-or-later"},
	"GPL-3.0":  {"GPL-3.0-only", "GPL-3.0-or-later"},
	"LGPL-2.1": {"LGPL-2.1-only", "LGPL-2.1-or-later"},
	"LGPL-3.0": {"LGPL-3.0-only", "LGPL-3.0-or-later"},
	"AGPL-3.0": {"AGPL-3.0-only", "AGPL-3.0-or-later"},
}

var references = func() []*reference {
	entries, err := templateFS.ReadDir("templates")
	if err != nil {
		panic(err) // fixed at build time
	}
	var out []*reference
	for _, e := range entries {
		b, err := templateFS.ReadFile("templates/" + e.Name())
		if err != nil {
			panic(err)
		}
		name := strings.TrimSuffix(e.Name(), path.Ext(e.Name()))
		serves := templateFor[name]
		if serves == nil {
			serves = []string{name}
		}
		out = append(out, &reference{name: name, grams: trigrams(Normalize(string(b))), serves: serves})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}()

// References lists the identifiers that have an embedded reference text.
func References() []string {
	var ids []string
	for _, r := range references {
		ids = append(ids, r.serves...)
	}
	sort.Strings(ids)
	return ids
}

var tagRE = regexp.MustCompile(`(?m)SPDX-License-Identifier:\s*([^\r\n*]+?)\s*(?:\*/|-->)?\s*$`)

// Text identifies the license in b. It returns false when nothing in the
// text is recognizable.
func Text(b []byte) (Match, bool) {
	raw := string(b)
	if m := tagRE.FindStringSubmatch(raw); m != nil {
		if e, err := spdx.Resolve(m[1]); err == nil {
			return Match{License: e.String(), Confidence: 1, Method: MethodTag}, true
		}
	}
	norm := Normalize(raw)
	if norm == "" {
		return Match{}, false
	}
	grams := trigrams(norm)
	if id := keyPhrase(norm); id != "" {
		sim := similarityFor(id, grams)
		conf := 0.8
		if sim > conf {
			conf = sim
		}
		return Match{License: id, Confidence: round(conf), Method: MethodKeyPhrase, Similarity: round(sim)}, true
	}
	var best *reference
	bestSim := 0.0
	for _, r := range references {
		if s := containment(r.grams, grams); s > bestSim {
			best, bestSim = r, s
		}
	}
	if best != nil && bestSim >= MinSimilarity {
		return Match{License: best.serves[0], Confidence: round(bestSim), Method: MethodSimilarity, Similarity: round(bestSim)}, true
	}
	return Match{}, false
}

// Similarity returns how much of the reference text for id appears in b,
// from 0 to 1, and false when there is no reference text for id.
func Similarity(id string, b []byte) (float64, bool) {
	r := referenceFor(id)
	if r == nil {
		return 0, false
	}
	return round(containment(r.grams, trigrams(Normalize(string(b))))), true
}

func referenceFor(id string) *reference {
	for _, r := range references {
		for _, s := range r.serves {
			if s == id {
				return r
			}
		}
	}
	return nil
}

func similarityFor(id string, grams map[string]struct{}) float64 {
	if r := referenceFor(id); r != nil {
		return containment(r.grams, grams)
	}
	return 0
}

func round(f float64) float64 { return float64(int(f*100+0.5)) / 100 }
