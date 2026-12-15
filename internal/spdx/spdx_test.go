package spdx

import "testing"

func TestLookup(t *testing.T) {
	cases := map[string]string{
		"MIT":        "MIT",
		"mit":        "MIT",
		"apache-2.0": "Apache-2.0",
		"GPL-3.0":    "GPL-3.0-only",
		"GPL-2.0+":   "GPL-2.0-or-later",
		"AGPL-3.0":   "AGPL-3.0-only",
	}
	for in, want := range cases {
		l, ok := Lookup(in)
		if !ok || l.ID != want {
			t.Errorf("Lookup(%q) = %q, %v; want %q", in, l.ID, ok, want)
		}
	}
	if _, ok := Lookup("WTFPL-ish"); ok {
		t.Error("unknown id found")
	}
}

func TestCategories(t *testing.T) {
	cases := map[string]Category{
		"MIT":           Permissive,
		"Apache-2.0":    Permissive,
		"MPL-2.0":       WeakCopyleft,
		"LGPL-2.1-only": WeakCopyleft,
		"GPL-3.0-only":  StrongCopyleft,
		"AGPL-3.0-only": NetworkCopyleft,
		"Nope-1.0":      Unknown,
	}
	for id, want := range cases {
		if got := CategoryOf(id); got != want {
			t.Errorf("CategoryOf(%q) = %s, want %s", id, got, want)
		}
	}
	for i, c := range Categories() {
		if c.Rank() != i {
			t.Errorf("%s rank %d, want %d", c, c.Rank(), i)
		}
		if c.Label() == "" {
			t.Errorf("%s has no label", c)
		}
	}
	if c, ok := ParseCategory("Weak copyleft"); !ok || c != WeakCopyleft {
		t.Errorf("ParseCategory: %s %v", c, ok)
	}
	if _, ok := ParseCategory("viral"); ok {
		t.Error("ParseCategory accepted nonsense")
	}
}

func TestCatalogIsConsistent(t *testing.T) {
	seen := map[string]bool{}
	for _, l := range All() {
		if seen[l.ID] {
			t.Errorf("duplicate %s", l.ID)
		}
		seen[l.ID] = true
		if l.Name == "" || l.Family == "" || l.Category == Unknown {
			t.Errorf("incomplete entry %+v", l)
		}
	}
}

func TestNormalize(t *testing.T) {
	cases := map[string]string{
		"MIT License":                 "MIT",
		"The MIT License (MIT)":       "MIT",
		"Apache 2.0":                  "Apache-2.0",
		"Apache License, Version 2.0": "Apache-2.0",
		"Apache License 2.0":          "Apache-2.0",
		"BSD 3-Clause":                "BSD-3-Clause",
		"New BSD License":             "BSD-3-Clause",
		"Simplified BSD":              "BSD-2-Clause",
		"GPLv3":                       "GPL-3.0-only",
		"GPLv2 or later":              "GPL-2.0-or-later",
		"GNU GPL v3":                  "GPL-3.0-only",
		"LGPL-2.1+":                   "LGPL-2.1-or-later",
		"MPL 2.0":                     "MPL-2.0",
		"AGPLv3":                      "AGPL-3.0-only",
		"ISC License":                 "ISC",
		"Unlicense":                   "Unlicense",
		"Boost Software License 1.0":  "BSL-1.0",
	}
	for in, want := range cases {
		got, ok := Normalize(in)
		if !ok || got != want {
			t.Errorf("Normalize(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, bad := range []string{"", "UNLICENSED", "Proprietary", "SEE LICENSE IN LICENSE.txt"} {
		if got, ok := Normalize(bad); ok {
			t.Errorf("Normalize(%q) = %q, want no match", bad, got)
		}
	}
}

func TestParseExpression(t *testing.T) {
	cases := []struct {
		in, want string
		cat      Category
	}{
		{"MIT", "MIT", Permissive},
		{"MIT OR Apache-2.0", "MIT OR Apache-2.0", Permissive},
		{"(MIT OR GPL-3.0)", "MIT OR GPL-3.0-only", Permissive},
		{"MIT AND GPL-2.0+", "MIT AND GPL-2.0-or-later", StrongCopyleft},
		{"mit and (lgpl-2.1 or bsd-3-clause)", "MIT AND (LGPL-2.1-only OR BSD-3-Clause)", Permissive},
		{"MIT/Apache-2.0", "MIT OR Apache-2.0", Permissive},
		{"GPL-2.0-only WITH Classpath-exception-2.0", "GPL-2.0-only WITH Classpath-exception-2.0", WeakCopyleft},
		{"AGPL-3.0-only OR LicenseRef-commercial", "AGPL-3.0-only OR LicenseRef-commercial", NetworkCopyleft},
		{"MIT AND LicenseRef-custom", "MIT AND LicenseRef-custom", Unknown},
		{"A OR B OR C", "A OR B OR C", Unknown},
	}
	for _, c := range cases {
		e, err := ParseExpression(c.in)
		if err != nil {
			t.Errorf("ParseExpression(%q): %v", c.in, err)
			continue
		}
		if e.String() != c.want {
			t.Errorf("ParseExpression(%q) = %q, want %q", c.in, e.String(), c.want)
		}
		if e.Category() != c.cat {
			t.Errorf("%q category %s, want %s", c.in, e.Category(), c.cat)
		}
	}
	for _, bad := range []string{"", "MIT OR", "(MIT", "AND MIT", "MIT WITH", "MIT )"} {
		if _, err := ParseExpression(bad); err == nil {
			t.Errorf("ParseExpression(%q) succeeded", bad)
		}
	}
}

func TestExprIDsAndKnown(t *testing.T) {
	e, err := Resolve("MIT OR (Apache-2.0 AND MIT)")
	if err != nil {
		t.Fatal(err)
	}
	ids := e.IDs()
	if len(ids) != 2 || ids[0] != "Apache-2.0" || ids[1] != "MIT" {
		t.Errorf("IDs = %v", ids)
	}
	if !e.Args[0].Known() {
		t.Error("MIT not known")
	}
	r, err := Resolve("Apache License, Version 2.0")
	if err != nil || r.String() != "Apache-2.0" {
		t.Errorf("Resolve free-form: %v %v", r, err)
	}
	if _, err := Resolve("  "); err == nil {
		t.Error("Resolve accepted empty input")
	}
}

func TestFromClassifier(t *testing.T) {
	cases := map[string]string{
		"License :: OSI Approved :: MIT License":                                             "MIT",
		"License :: OSI Approved :: Apache Software License":                                 "Apache-2.0",
		"License :: OSI Approved :: GNU General Public License v3 (GPLv3)":                   "GPL-3.0-only",
		"License :: OSI Approved :: GNU Lesser General Public License v2 or later (LGPLv2+)": "LGPL-2.0-or-later",
		"License :: OSI Approved :: Mozilla Public License 2.0 (MPL 2.0)":                    "MPL-2.0",
	}
	for in, want := range cases {
		got, ok := FromClassifier(in)
		if !ok || got != want {
			t.Errorf("FromClassifier(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, bad := range []string{"License :: OSI Approved", "Programming Language :: Python :: 3"} {
		if _, ok := FromClassifier(bad); ok {
			t.Errorf("FromClassifier(%q) matched", bad)
		}
	}
}
