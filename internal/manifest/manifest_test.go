package manifest

import (
	"errors"
	"io"
	"strings"
	"testing"
)

const goMod = `module example.com/demo

go 1.25.0

require example.com/single v1.0.0

require (
	example.com/fastjson v1.4.0
	"example.com/Quoted" v0.2.0 // pinned
	example.com/bytepool v1.1.0 // indirect
)

replace example.com/fastjson v1.4.0 => example.com/fastjson-fork v1.4.1

replace example.com/local => ./third_party/local

exclude example.com/bad v0.0.1
toolchain go1.25.4
`

func TestParseGoMod(t *testing.T) {
	m, err := ParseGoMod(strings.NewReader(goMod))
	if err != nil {
		t.Fatal(err)
	}
	if m.Module != "example.com/demo" || m.Go != "1.25.0" {
		t.Errorf("module %q go %q", m.Module, m.Go)
	}
	want := []GoRequire{
		{"example.com/single", "v1.0.0", false},
		{"example.com/fastjson", "v1.4.0", false},
		{"example.com/Quoted", "v0.2.0", false},
		{"example.com/bytepool", "v1.1.0", true},
	}
	if len(m.Require) != len(want) {
		t.Fatalf("requires: %+v", m.Require)
	}
	for i, w := range want {
		if m.Require[i] != w {
			t.Errorf("require %d = %+v, want %+v", i, m.Require[i], w)
		}
	}
	r, ok := m.Replacement("example.com/fastjson", "v1.4.0")
	if !ok || r.New != "example.com/fastjson-fork" || r.NewVersion != "v1.4.1" {
		t.Errorf("replacement %+v %v", r, ok)
	}
	r, ok = m.Replacement("example.com/local", "v9.9.9")
	if !ok || r.New != "./third_party/local" || r.NewVersion != "" {
		t.Errorf("local replacement %+v %v", r, ok)
	}
	if _, ok := m.Replacement("example.com/none", "v1"); ok {
		t.Error("unexpected replacement")
	}
}

func TestParseGoModErrors(t *testing.T) {
	for _, bad := range []string{"require (\nexample.com/a v1\n", "require example.com/a\n", "module\n", "replace a =>\n"} {
		if _, err := ParseGoMod(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestEscapePath(t *testing.T) {
	if got := EscapePath("github.com/BurntSushi/toml"); got != "github.com/!burnt!sushi/toml" {
		t.Errorf("EscapePath = %q", got)
	}
}

func TestParsePackageJSON(t *testing.T) {
	cases := map[string]string{
		`{"license": "MIT"}`:                                      "MIT",
		`{"license": {"type": "ISC", "url": "x"}}`:                "ISC",
		`{"licenses": [{"type": "MIT"}, {"type": "Apache-2.0"}]}`: "(MIT OR Apache-2.0)",
		`{"licenses": [{"type": "BSD-2-Clause"}]}`:                "BSD-2-Clause",
		`{"license": " SEE LICENSE IN LICENSE.md "}`:              "SEE LICENSE IN LICENSE.md",
		`{"name": "x"}`: "",
	}
	for in, want := range cases {
		p, err := ParsePackageJSON([]byte(in))
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if p.License != want {
			t.Errorf("%s: license %q, want %q", in, p.License, want)
		}
	}
	if _, err := ParsePackageJSON([]byte(`{`)); err == nil {
		t.Error("accepted broken JSON")
	}
}

func TestPackageJSONDeps(t *testing.T) {
	p, err := ParsePackageJSON([]byte(`{
		"name": "web", "version": "1.0.0",
		"dependencies": {"b": "^1.2.0", "a": "~2.0.1"},
		"optionalDependencies": {"c": "3.0.0", "a": "9"},
		"devDependencies": {"d": ">=1 <2"}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	deps := p.Deps(false)
	if len(deps) != 3 || deps[0].Name != "a" || deps[0].Spec != "~2.0.1" || deps[2].Name != "c" {
		t.Errorf("Deps(false) = %+v", deps)
	}
	all := p.Deps(true)
	if len(all) != 4 || !all[3].Dev {
		t.Errorf("Deps(true) = %+v", all)
	}
	for in, want := range map[string]string{"^1.2.3": "1.2.3", "~0.4.0": "0.4.0", "1.0.0": "1.0.0", ">=1 <2": ">=1 <2", "*": "*", "v2.0.0": "2.0.0"} {
		if got := PinnedVersion(in); got != want {
			t.Errorf("PinnedVersion(%q) = %q, want %q", in, got, want)
		}
	}
	if f, ok := SeeLicenseIn("see license in COPYING"); !ok || f != "COPYING" {
		t.Errorf("SeeLicenseIn = %q %v", f, ok)
	}
}

func TestParseRequirements(t *testing.T) {
	main := `# app requirements
requests-lite==2.1.0
Tabulate_X[wide] >= 0.9, <1.0   # table output
qtbind==5.15 ; python_version >= "3.8"
--index-url https://pypi.example.com/simple
-e ./local-pkg
https://example.com/pkg.tar.gz
-r extra.txt
chardet-mini==4.0.* \
    --hash=sha256:abc
`
	files := map[string]string{"extra.txt": "unknownpkg==0.1\n-r requirements.txt\n"}
	open := func(name string) (io.ReadCloser, error) {
		s, ok := files[name]
		if !ok {
			return nil, errors.New("missing " + name)
		}
		return io.NopCloser(strings.NewReader(s)), nil
	}
	reqs, err := ParseRequirements(strings.NewReader(main), "requirements.txt", open)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range reqs {
		names = append(names, r.Name+"|"+r.Version)
	}
	got := strings.Join(names, ",")
	want := "requests-lite|2.1.0,Tabulate_X|,qtbind|5.15,unknownpkg|0.1,chardet-mini|"
	if got != want {
		t.Errorf("requirements = %s\nwant          %s", got, want)
	}
	if reqs[1].Spec != ">=0.9,<1.0" || reqs[3].File != "extra.txt" {
		t.Errorf("spec %q file %q", reqs[1].Spec, reqs[3].File)
	}
	if _, err := ParseRequirements(strings.NewReader("-r nope.txt\n"), "r.txt", open); err == nil {
		t.Error("missing include not reported")
	}
	if _, err := ParseRequirements(strings.NewReader("!!!\n"), "r.txt", nil); err == nil {
		t.Error("garbage accepted")
	}
}

func TestNormalizePyName(t *testing.T) {
	for in, want := range map[string]string{"Tabulate_X": "tabulate-x", "zope.interface": "zope-interface", "a--_b": "a-b"} {
		if got := NormalizePyName(in); got != want {
			t.Errorf("NormalizePyName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseMetadata(t *testing.T) {
	src := `Metadata-Version: 2.1
Name: qtbind
Version: 5.15.0
License: GPL v3
        with extra words
Classifier: License :: OSI Approved :: GNU General Public License v3 (GPLv3)
Classifier: Programming Language :: Python :: 3
Requires-Dist: sip-lite (>=4.19)
Requires-Dist: pytest ; extra == "test"
License-File: LICENSE

Long description: License: MIT
`
	m, err := ParseMetadata(strings.NewReader(src))
	if err != nil {
		t.Fatal(err)
	}
	if m.Name != "qtbind" || m.Version != "5.15.0" {
		t.Errorf("name %q version %q", m.Name, m.Version)
	}
	if m.License != "GPL v3\nwith extra words" {
		t.Errorf("license %q", m.License)
	}
	if len(m.Classifiers) != 2 || len(m.Requires) != 1 || m.Requires[0] != "sip-lite" {
		t.Errorf("classifiers %v requires %v", m.Classifiers, m.Requires)
	}
	if len(m.LicenseFiles) != 1 || m.LicenseFiles[0] != "LICENSE" {
		t.Errorf("license files %v", m.LicenseFiles)
	}
	if _, err := ParseMetadata(strings.NewReader("no colon here\n")); err == nil {
		t.Error("garbage accepted")
	}
}
