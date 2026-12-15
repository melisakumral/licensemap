package detect

import (
	"strings"
	"testing"
)

func ref(t *testing.T, name string) string {
	t.Helper()
	b, err := templateFS.ReadFile("templates/" + name + ".txt")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestNormalize(t *testing.T) {
	in := "Copyright (c) 2026 Example Corp\n\nThe Licence: “AS IS” & more -- see https://example.com/x\n"
	want := "the license as is and more see example com x"
	if got := Normalize(in); got != want {
		t.Errorf("Normalize = %q, want %q", got, want)
	}
	keep := "Copyright notice must be retained."
	if Normalize(keep) == "" {
		t.Error("a sentence about the copyright notice was dropped")
	}
}

func TestEveryReferenceIdentifiesItself(t *testing.T) {
	want := map[string]string{
		"MIT": "MIT", "ISC": "ISC", "0BSD": "0BSD", "BSD-2-Clause": "BSD-2-Clause",
		"BSD-3-Clause": "BSD-3-Clause", "Unlicense": "Unlicense", "Zlib": "Zlib",
		"BSL-1.0": "BSL-1.0", "Apache-2.0": "Apache-2.0", "MPL-2.0": "MPL-2.0",
		"GPL-2.0": "GPL-2.0-only", "GPL-3.0": "GPL-3.0-only", "LGPL-2.1": "LGPL-2.1-only",
		"LGPL-3.0": "LGPL-3.0-only", "AGPL-3.0": "AGPL-3.0-only",
	}
	for name, id := range want {
		m, ok := Text([]byte("Copyright (c) 2026 Example Authors\n\n" + ref(t, name)))
		if !ok {
			t.Errorf("%s: not recognized", name)
			continue
		}
		if m.License != id {
			t.Errorf("%s: got %s (%s), want %s", name, m.License, m.Method, id)
		}
		if m.Method != MethodKeyPhrase || m.Similarity < 0.99 {
			t.Errorf("%s: method %s similarity %.2f", name, m.Method, m.Similarity)
		}
	}
	if len(References()) < len(want) {
		t.Errorf("References() = %v", References())
	}
}

func TestSPDXTagWins(t *testing.T) {
	src := "// SPDX-License-Identifier: MIT OR Apache-2.0\npackage x\n" + ref(t, "GPL-3.0")
	m, ok := Text([]byte(src))
	if !ok || m.License != "MIT OR Apache-2.0" || m.Method != MethodTag || m.Confidence != 1 {
		t.Errorf("got %+v %v", m, ok)
	}
	css := "/* SPDX-License-Identifier: BSD-3-Clause */\n"
	if m, _ := Text([]byte(css)); m.License != "BSD-3-Clause" {
		t.Errorf("block comment tag: %+v", m)
	}
}

func TestOrLaterNotice(t *testing.T) {
	notice := `This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.`
	m, ok := Text([]byte(notice))
	if !ok || m.License != "GPL-3.0-or-later" {
		t.Errorf("got %+v %v", m, ok)
	}
	lgpl := "Licensed under the GNU Lesser General Public License version 2.1 only."
	if m, _ := Text([]byte(lgpl)); m.License != "LGPL-2.1-only" {
		t.Errorf("lgpl notice: %+v", m)
	}
}

func TestEarliestTitleWins(t *testing.T) {
	// The MPL names the GPL as a secondary license; the GPL names the AGPL.
	mpl := ref(t, "MPL-2.0") + "\n\"Secondary License\" means either the GNU General Public License, Version 2.0"
	if m, _ := Text([]byte(mpl)); m.License != "MPL-2.0" {
		t.Errorf("mpl: %+v", m)
	}
	gpl := ref(t, "GPL-3.0") + "\n13. Use with the GNU Affero General Public License, version 3."
	if m, _ := Text([]byte(gpl)); m.License != "GPL-3.0-only" {
		t.Errorf("gpl: %+v", m)
	}
}

func TestSimilarityWithoutKeyPhrase(t *testing.T) {
	mit := strings.Replace(ref(t, "MIT"), "Permission is hereby granted, free of charge,", "Permission is granted, without charge,", 1)
	m, ok := Text([]byte(mit))
	if !ok || m.License != "MIT" || m.Method != MethodSimilarity {
		t.Fatalf("got %+v %v", m, ok)
	}
	if m.Confidence < MinSimilarity || m.Confidence >= 1 {
		t.Errorf("confidence %.2f", m.Confidence)
	}
}

func TestUnrecognized(t *testing.T) {
	for _, s := range []string{"", "All rights reserved. Do not copy.", "Copyright (c) 2026 Nobody\n"} {
		if m, ok := Text([]byte(s)); ok {
			t.Errorf("%q recognized as %+v", s, m)
		}
	}
	half := ref(t, "BSD-3-Clause")[:300]
	if m, ok := Text([]byte(strings.Replace(half, "Redistribution and use", "Use", 1))); ok {
		t.Errorf("a fragment was recognized as %+v", m)
	}
}

func TestSimilarity(t *testing.T) {
	s, ok := Similarity("GPL-3.0-or-later", []byte(ref(t, "GPL-3.0")))
	if !ok || s != 1 {
		t.Errorf("Similarity = %.2f %v", s, ok)
	}
	if _, ok := Similarity("SSPL-1.0", nil); ok {
		t.Error("SSPL has no reference text")
	}
}
