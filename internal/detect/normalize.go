package detect

import "strings"

// Normalize prepares license text for comparison: copyright lines are
// dropped (they name holders and years, not terms), British spellings and
// common variants are folded, everything but letters and digits becomes a
// space, and runs of spaces collapse.
func Normalize(s string) string {
	var kept []string
	for _, line := range strings.Split(s, "\n") {
		l := strings.ToLower(strings.TrimSpace(line))
		if isCopyrightLine(l) {
			continue
		}
		kept = append(kept, l)
	}
	t := strings.Join(kept, " ")
	t = strings.NewReplacer(
		"licence", "license",
		"&", " and ",
		"http://", "",
		"https://", "",
		"‘", "'", "’", "'", "“", "\"", "”", "\"",
	).Replace(t)
	var b strings.Builder
	space := true
	for _, r := range t {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
			space = false
			continue
		}
		if !space {
			b.WriteByte(' ')
			space = true
		}
	}
	return strings.TrimSpace(b.String())
}

func isCopyrightLine(l string) bool {
	if strings.HasPrefix(l, "copyright") || strings.HasPrefix(l, "(c)") || strings.HasPrefix(l, "©") {
		// "copyright notice" sentences are terms, not holder lines.
		return !strings.Contains(l, "notice") && !strings.Contains(l, "holder") && !strings.Contains(l, "license")
	}
	return false
}

// trigrams returns the set of word trigrams in normalized text.
func trigrams(norm string) map[string]struct{} {
	w := strings.Fields(norm)
	set := make(map[string]struct{}, len(w))
	for i := 0; i+2 < len(w); i++ {
		set[w[i]+" "+w[i+1]+" "+w[i+2]] = struct{}{}
	}
	return set
}

// containment is the share of the reference trigrams found in the text.
// It tolerates extra text around the license (a header, a second license)
// but drops when the license wording itself is changed or cut.
func containment(ref, text map[string]struct{}) float64 {
	if len(ref) == 0 {
		return 0
	}
	n := 0
	for g := range ref {
		if _, ok := text[g]; ok {
			n++
		}
	}
	return float64(n) / float64(len(ref))
}
