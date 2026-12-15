package detect

import "strings"

// title is a phrase that names a license family, with a function that
// picks the exact identifier from the text that follows it.
type title struct {
	phrase  string
	resolve func(after, all string) string
}

// Many license texts mention other licenses (the GPL names the Affero GPL,
// the MPL names the GPL as a secondary license), so the phrase that occurs
// first in the text wins.
var titles = []title{
	{"gnu affero general public license", gnu("AGPL")},
	{"gnu lesser general public license", gnu("LGPL")},
	{"gnu library general public license", gnu("LGPL")},
	{"gnu general public license", gnu("GPL")},
	{"apache license", func(after, _ string) string {
		if versionNear(after, "2 0") {
			return "Apache-2.0"
		}
		return ""
	}},
	{"mozilla public license", func(after, _ string) string {
		if versionNear(after, "2 0") {
			return "MPL-2.0"
		}
		return ""
	}},
	{"eclipse public license", func(after, _ string) string {
		switch {
		case versionNear(after, "2 0"):
			return "EPL-2.0"
		case versionNear(after, "1 0"):
			return "EPL-1.0"
		}
		return ""
	}},
	{"common development and distribution license", func(after, _ string) string {
		if versionNear(after, "1 0") {
			return "CDDL-1.0"
		}
		return ""
	}},
	{"server side public license", fixed("SSPL-1.0")},
	{"boost software license", fixed("BSL-1.0")},
	{"this is free and unencumbered software released into the public domain", fixed("Unlicense")},
	{"cc0 1 0 universal", fixed("CC0-1.0")},
	{"permission is hereby granted free of charge to any person obtaining a copy", func(_, all string) string {
		if !strings.Contains(all, "the above copyright notice and this permission notice shall be included") {
			return "MIT-0"
		}
		return "MIT"
	}},
	{"redistribution and use in source and binary forms with or without modification are permitted", func(_, all string) string {
		if strings.Contains(all, "neither the name") || strings.Contains(all, "may be used to endorse or promote products") {
			return "BSD-3-Clause"
		}
		return "BSD-2-Clause"
	}},
	{"permission to use copy modify and or distribute this software for any purpose with or without fee is hereby granted", func(after, _ string) string {
		if strings.HasPrefix(strings.TrimSpace(after), "provided that the above copyright notice") {
			return "ISC"
		}
		return "0BSD"
	}},
	{"permission to use copy modify and distribute this software for any purpose with or without fee is hereby granted", func(after, _ string) string {
		if strings.HasPrefix(strings.TrimSpace(after), "provided that the above copyright notice") {
			return "ISC"
		}
		return "0BSD"
	}},
	{"in no event will the authors be held liable for any damages arising from the use of this software", fixed("Zlib")},
}

func fixed(id string) func(string, string) string {
	return func(string, string) string { return id }
}

// gnu resolves a GNU license title to a versioned identifier. A short
// notice that says "or (at your option) any later version" becomes the
// "-or-later" form; the full license text, which contains that phrase in
// its how-to appendix, stays "-only".
func gnu(family string) func(after, all string) string {
	return func(after, all string) string {
		var v string
		switch {
		case versionNear(after, "3"):
			v = "3.0"
		case versionNear(after, "2 1"):
			v = "2.1"
		case versionNear(after, "2"):
			v = "2.0"
		default:
			return ""
		}
		if family == "AGPL" && v != "3.0" || family == "GPL" && v == "2.1" {
			return ""
		}
		suffix := "-only"
		if strings.Contains(all, "any later version") && !strings.Contains(all, "terms and conditions") {
			suffix = "-or-later"
		}
		return family + "-" + v + suffix
	}
}

// versionNear reports whether "version <v>" or "v <v>" starts within the
// first few words after a title.
func versionNear(after, v string) bool {
	words := strings.Fields(after)
	if len(words) > 12 {
		words = words[:12]
	}
	window := " " + strings.Join(words, " ") + " "
	for _, p := range []string{" version " + v + " ", " v" + v + " ", " v " + v + " "} {
		if strings.Contains(window, p) {
			return true
		}
	}
	return false
}

// keyPhrase returns the identifier named by the earliest title phrase in
// normalized text, or "".
func keyPhrase(norm string) string {
	bestAt := -1
	best := ""
	for _, t := range titles {
		i := strings.Index(norm, t.phrase)
		if i < 0 || (bestAt >= 0 && i >= bestAt) {
			continue
		}
		if id := t.resolve(norm[i+len(t.phrase):], norm); id != "" {
			bestAt, best = i, id
		}
	}
	return best
}
