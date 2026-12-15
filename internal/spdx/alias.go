package spdx

import "strings"

// aliases maps squashed free-form names (see squash) to SPDX identifiers.
var aliases = map[string]string{
	"mit":                  "MIT",
	"mitx11":               "MIT",
	"expat":                "MIT",
	"isc":                  "ISC",
	"iscl":                 "ISC",
	"apache":               "Apache-2.0",
	"apache2":              "Apache-2.0",
	"apache20":             "Apache-2.0",
	"apachev2":             "Apache-2.0",
	"asl20":                "Apache-2.0",
	"bsd":                  "BSD-3-Clause",
	"newbsd":               "BSD-3-Clause",
	"bsdnew":               "BSD-3-Clause",
	"revisedbsd":           "BSD-3-Clause",
	"modifiedbsd":          "BSD-3-Clause",
	"bsd3":                 "BSD-3-Clause",
	"bsd3clause":           "BSD-3-Clause",
	"3clausebsd":           "BSD-3-Clause",
	"simplifiedbsd":        "BSD-2-Clause",
	"freebsd":              "BSD-2-Clause",
	"bsd2":                 "BSD-2-Clause",
	"bsd2clause":           "BSD-2-Clause",
	"2clausebsd":           "BSD-2-Clause",
	"zerobsd":              "0BSD",
	"unlicense":            "Unlicense",
	"cc0":                  "CC0-1.0",
	"cc010":                "CC0-1.0",
	"zlib":                 "Zlib",
	"zliblibpng":           "Zlib",
	"boost":                "BSL-1.0",
	"boost10":              "BSL-1.0",
	"psf":                  "PSF-2.0",
	"psf2":                 "PSF-2.0",
	"psf20":                "PSF-2.0",
	"python":               "Python-2.0",
	"mpl":                  "MPL-2.0",
	"mpl2":                 "MPL-2.0",
	"mpl20":                "MPL-2.0",
	"mozillapublic20":      "MPL-2.0",
	"epl":                  "EPL-2.0",
	"epl1":                 "EPL-1.0",
	"epl10":                "EPL-1.0",
	"epl2":                 "EPL-2.0",
	"epl20":                "EPL-2.0",
	"eclipsepublic10":      "EPL-1.0",
	"eclipsepublic20":      "EPL-2.0",
	"cddl":                 "CDDL-1.0",
	"cddl10":               "CDDL-1.0",
	"gpl2":                 "GPL-2.0-only",
	"gplv2":                "GPL-2.0-only",
	"gpl20":                "GPL-2.0-only",
	"gnugpl2":              "GPL-2.0-only",
	"gnugplv2":             "GPL-2.0-only",
	"gnugeneralpublic2":    "GPL-2.0-only",
	"gnugeneralpublicv2":   "GPL-2.0-only",
	"gpl2+":                "GPL-2.0-or-later",
	"gplv2+":               "GPL-2.0-or-later",
	"gpl20+":               "GPL-2.0-or-later",
	"gpl2orlater":          "GPL-2.0-or-later",
	"gplv2orlater":         "GPL-2.0-or-later",
	"gpl":                  "GPL-3.0-only",
	"gpl3":                 "GPL-3.0-only",
	"gplv3":                "GPL-3.0-only",
	"gpl30":                "GPL-3.0-only",
	"gnugpl":               "GPL-3.0-only",
	"gnugpl3":              "GPL-3.0-only",
	"gnugplv3":             "GPL-3.0-only",
	"gnugeneralpublic3":    "GPL-3.0-only",
	"gnugeneralpublicv3":   "GPL-3.0-only",
	"gpl3+":                "GPL-3.0-or-later",
	"gplv3+":               "GPL-3.0-or-later",
	"gpl30+":               "GPL-3.0-or-later",
	"gpl3orlater":          "GPL-3.0-or-later",
	"gplv3orlater":         "GPL-3.0-or-later",
	"lgpl2":                "LGPL-2.0-only",
	"lgplv2":               "LGPL-2.0-only",
	"lgpl2+":               "LGPL-2.0-or-later",
	"lgplv2+":              "LGPL-2.0-or-later",
	"lgpl21":               "LGPL-2.1-only",
	"lgplv21":              "LGPL-2.1-only",
	"lgpl21+":              "LGPL-2.1-or-later",
	"lgplv21+":             "LGPL-2.1-or-later",
	"lgpl":                 "LGPL-3.0-only",
	"lgpl3":                "LGPL-3.0-only",
	"lgplv3":               "LGPL-3.0-only",
	"lgpl30":               "LGPL-3.0-only",
	"gnulessergeneralpub3": "LGPL-3.0-only",
	"lgpl3+":               "LGPL-3.0-or-later",
	"lgplv3+":              "LGPL-3.0-or-later",
	"lgpl30+":              "LGPL-3.0-or-later",
	"agpl":                 "AGPL-3.0-only",
	"agpl3":                "AGPL-3.0-only",
	"agplv3":               "AGPL-3.0-only",
	"agpl30":               "AGPL-3.0-only",
	"gnuaffero3":           "AGPL-3.0-only",
	"agpl3+":               "AGPL-3.0-or-later",
	"agplv3+":              "AGPL-3.0-or-later",
	"agpl30+":              "AGPL-3.0-or-later",
	"sspl":                 "SSPL-1.0",
	"sspl1":                "SSPL-1.0",
	"sspl10":               "SSPL-1.0",
}

func init() {
	for _, l := range catalog {
		aliases[squash(l.ID)] = l.ID
		aliases[squash(l.Name)] = l.ID
	}
	for old, cur := range deprecated {
		aliases[squash(old)] = cur
	}
}

// squash reduces a free-form license name to a lookup key: lower case,
// filler words removed, letters, digits and "+" kept.
func squash(s string) string {
	s = strings.ToLower(s)
	s = strings.ReplaceAll(s, "licence", "license")
	s = strings.ReplaceAll(s, "or later", "+")
	s = strings.ReplaceAll(s, "or-later", "+")
	s = strings.ReplaceAll(s, "-only", "")
	for _, w := range []string{"the ", "licenses", "license", "version", "software", "agreement"} {
		s = strings.ReplaceAll(s, w, " ")
	}
	var b strings.Builder
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '+' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Normalize turns a free-form license name ("Apache 2.0", "GPLv3+",
// "BSD 3-Clause") or an SPDX identifier into a current SPDX identifier.
func Normalize(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", false
	}
	if l, ok := Lookup(s); ok {
		return l.ID, true
	}
	if id, ok := aliases[squash(s)]; ok {
		return id, true
	}
	// "The MIT License (MIT)": try the text outside, then inside, the
	// parentheses.
	if i := strings.IndexByte(s, '('); i > 0 {
		if j := strings.IndexByte(s[i:], ')'); j > 0 {
			if id, ok := aliases[squash(s[:i]+s[i+j+1:])]; ok {
				return id, true
			}
			if id, ok := aliases[squash(s[i+1:i+j])]; ok {
				return id, true
			}
		}
	}
	return "", false
}
