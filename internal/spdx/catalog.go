// Package spdx knows SPDX license identifiers, the categories they fall
// into, the free-form names people write instead of them, and the SPDX
// license expression syntax.
package spdx

import (
	"sort"
	"strings"
)

// Category groups licenses by how far their obligations reach.
type Category string

// The categories, from least to most restrictive.
const (
	Permissive      Category = "permissive"
	WeakCopyleft    Category = "weak-copyleft"
	StrongCopyleft  Category = "strong-copyleft"
	NetworkCopyleft Category = "network-copyleft"
	Unknown         Category = "unknown"
)

// Categories lists every category in rank order.
func Categories() []Category {
	return []Category{Permissive, WeakCopyleft, StrongCopyleft, NetworkCopyleft, Unknown}
}

// Rank orders categories: permissive 0 up to network copyleft 3. Unknown
// ranks last because nothing can be assumed about it.
func (c Category) Rank() int {
	switch c {
	case Permissive:
		return 0
	case WeakCopyleft:
		return 1
	case StrongCopyleft:
		return 2
	case NetworkCopyleft:
		return 3
	}
	return 4
}

// Label is the human-readable name of the category.
func (c Category) Label() string {
	switch c {
	case Permissive:
		return "Permissive"
	case WeakCopyleft:
		return "Weak copyleft"
	case StrongCopyleft:
		return "Strong copyleft"
	case NetworkCopyleft:
		return "Network copyleft"
	}
	return "Unknown"
}

// ParseCategory accepts a category name such as "weak-copyleft" or
// "weak copyleft".
func ParseCategory(s string) (Category, bool) {
	k := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s)), " ", "-")
	k = strings.ReplaceAll(k, "_", "-")
	for _, c := range Categories() {
		if string(c) == k {
			return c, true
		}
	}
	return "", false
}

// License describes one SPDX license.
type License struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Category Category `json:"category"`
	Family   string   `json:"family"`
	OSI      bool     `json:"osi"`
}

var catalog = []License{
	{"0BSD", "BSD Zero Clause License", Permissive, "BSD", true},
	{"Apache-2.0", "Apache License 2.0", Permissive, "Apache", true},
	{"BSD-2-Clause", "BSD 2-Clause \"Simplified\" License", Permissive, "BSD", true},
	{"BSD-3-Clause", "BSD 3-Clause \"New\" or \"Revised\" License", Permissive, "BSD", true},
	{"BSL-1.0", "Boost Software License 1.0", Permissive, "Boost", true},
	{"CC0-1.0", "Creative Commons Zero v1.0 Universal", Permissive, "CC0", false},
	{"ISC", "ISC License", Permissive, "ISC", true},
	{"MIT", "MIT License", Permissive, "MIT", true},
	{"MIT-0", "MIT No Attribution", Permissive, "MIT", true},
	{"PSF-2.0", "Python Software Foundation License 2.0", Permissive, "Python", false},
	{"Python-2.0", "Python License 2.0", Permissive, "Python", true},
	{"Unlicense", "The Unlicense", Permissive, "Unlicense", true},
	{"Zlib", "zlib License", Permissive, "Zlib", true},

	{"CDDL-1.0", "Common Development and Distribution License 1.0", WeakCopyleft, "CDDL", true},
	{"EPL-1.0", "Eclipse Public License 1.0", WeakCopyleft, "EPL", true},
	{"EPL-2.0", "Eclipse Public License 2.0", WeakCopyleft, "EPL", true},
	{"LGPL-2.0-only", "GNU Library General Public License v2 only", WeakCopyleft, "LGPL", true},
	{"LGPL-2.0-or-later", "GNU Library General Public License v2 or later", WeakCopyleft, "LGPL", true},
	{"LGPL-2.1-only", "GNU Lesser General Public License v2.1 only", WeakCopyleft, "LGPL", true},
	{"LGPL-2.1-or-later", "GNU Lesser General Public License v2.1 or later", WeakCopyleft, "LGPL", true},
	{"LGPL-3.0-only", "GNU Lesser General Public License v3.0 only", WeakCopyleft, "LGPL", true},
	{"LGPL-3.0-or-later", "GNU Lesser General Public License v3.0 or later", WeakCopyleft, "LGPL", true},
	{"MPL-2.0", "Mozilla Public License 2.0", WeakCopyleft, "MPL", true},

	{"GPL-2.0-only", "GNU General Public License v2.0 only", StrongCopyleft, "GPL", true},
	{"GPL-2.0-or-later", "GNU General Public License v2.0 or later", StrongCopyleft, "GPL", true},
	{"GPL-3.0-only", "GNU General Public License v3.0 only", StrongCopyleft, "GPL", true},
	{"GPL-3.0-or-later", "GNU General Public License v3.0 or later", StrongCopyleft, "GPL", true},

	{"AGPL-3.0-only", "GNU Affero General Public License v3.0 only", NetworkCopyleft, "AGPL", true},
	{"AGPL-3.0-or-later", "GNU Affero General Public License v3.0 or later", NetworkCopyleft, "AGPL", true},
	{"SSPL-1.0", "Server Side Public License, v 1", NetworkCopyleft, "SSPL", false},
}

// deprecated maps retired SPDX identifiers to their current form.
var deprecated = map[string]string{
	"gpl-2.0":   "GPL-2.0-only",
	"gpl-2.0+":  "GPL-2.0-or-later",
	"gpl-3.0":   "GPL-3.0-only",
	"gpl-3.0+":  "GPL-3.0-or-later",
	"lgpl-2.0":  "LGPL-2.0-only",
	"lgpl-2.0+": "LGPL-2.0-or-later",
	"lgpl-2.1":  "LGPL-2.1-only",
	"lgpl-2.1+": "LGPL-2.1-or-later",
	"lgpl-3.0":  "LGPL-3.0-only",
	"lgpl-3.0+": "LGPL-3.0-or-later",
	"agpl-3.0":  "AGPL-3.0-only",
	"agpl-3.0+": "AGPL-3.0-or-later",
}

var byID = func() map[string]License {
	m := make(map[string]License, len(catalog))
	for _, l := range catalog {
		m[strings.ToLower(l.ID)] = l
	}
	return m
}()

// Lookup finds a license by SPDX identifier, ignoring case and accepting
// deprecated identifiers such as GPL-3.0.
func Lookup(id string) (License, bool) {
	k := strings.ToLower(strings.TrimSpace(id))
	if cur, ok := deprecated[k]; ok {
		k = strings.ToLower(cur)
	}
	l, ok := byID[k]
	return l, ok
}

// All returns the catalog sorted by identifier.
func All() []License {
	out := append([]License(nil), catalog...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// CategoryOf returns the category of a license identifier, Unknown when it
// is not in the catalog.
func CategoryOf(id string) Category {
	if l, ok := Lookup(id); ok {
		return l.Category
	}
	return Unknown
}
