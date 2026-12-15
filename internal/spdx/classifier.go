package spdx

import "strings"

// classifiers maps the last segment of Python trove classifiers
// ("License :: OSI Approved :: MIT License") to SPDX identifiers.
var classifiers = map[string]string{
	"mit license":                                                "MIT",
	"mit no attribution license (mit-0)":                         "MIT-0",
	"isc license (iscl)":                                         "ISC",
	"apache software license":                                    "Apache-2.0",
	"bsd license":                                                "BSD-3-Clause",
	"zero-clause bsd (0bsd)":                                     "0BSD",
	"the unlicense (unlicense)":                                  "Unlicense",
	"zlib/libpng license":                                        "Zlib",
	"boost software license 1.0 (bsl-1.0)":                       "BSL-1.0",
	"python software foundation license":                         "PSF-2.0",
	"cc0 1.0 universal (cc0 1.0) public domain dedication":       "CC0-1.0",
	"mozilla public license 2.0 (mpl 2.0)":                       "MPL-2.0",
	"eclipse public license 1.0 (epl-1.0)":                       "EPL-1.0",
	"eclipse public license 2.0 (epl-2.0)":                       "EPL-2.0",
	"common development and distribution license 1.0 (cddl-1.0)": "CDDL-1.0",
	"gnu library or lesser general public license (lgpl)":        "LGPL-2.0-or-later",
	"gnu lesser general public license v2 (lgplv2)":              "LGPL-2.0-only",
	"gnu lesser general public license v2 or later (lgplv2+)":    "LGPL-2.0-or-later",
	"gnu lesser general public license v3 (lgplv3)":              "LGPL-3.0-only",
	"gnu lesser general public license v3 or later (lgplv3+)":    "LGPL-3.0-or-later",
	"gnu general public license (gpl)":                           "GPL-2.0-or-later",
	"gnu general public license v2 (gplv2)":                      "GPL-2.0-only",
	"gnu general public license v2 or later (gplv2+)":            "GPL-2.0-or-later",
	"gnu general public license v3 (gplv3)":                      "GPL-3.0-only",
	"gnu general public license v3 or later (gplv3+)":            "GPL-3.0-or-later",
	"gnu affero general public license v3":                       "AGPL-3.0-only",
	"gnu affero general public license v3 or later (agplv3+)":    "AGPL-3.0-or-later",
}

// FromClassifier maps a Python "License :: ..." trove classifier to an
// SPDX identifier.
func FromClassifier(c string) (string, bool) {
	if !strings.HasPrefix(strings.TrimSpace(c), "License ::") {
		return "", false
	}
	parts := strings.Split(c, "::")
	last := strings.ToLower(strings.TrimSpace(parts[len(parts)-1]))
	if id, ok := classifiers[last]; ok {
		return id, true
	}
	return Normalize(last)
}
