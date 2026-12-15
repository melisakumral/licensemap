package scan

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/melisakumral/licensemap/internal/spdx"
)

func demo(t *testing.T) *Result {
	t.Helper()
	res, err := Run(Options{
		Dir:        filepath.Join("..", "..", "testdata", "demo"),
		GoModCache: filepath.Join("..", "..", "testdata", "gomodcache"),
		Now:        func() time.Time { return time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestDemoLicenses(t *testing.T) {
	res := demo(t)
	want := map[string]string{
		"go/example.com/fastjson@v1.4.0":    "MIT",
		"go/example.com/netkit@v0.9.2":      "Apache-2.0",
		"go/example.com/ledgerdb/v2@v2.3.1": "AGPL-3.0-only",
		"go/example.com/bytepool@v1.1.0":    "BSD-3-Clause",
		"go/example.com/ringbuf@v0.2.0":     "MPL-2.0",
		"go/example.com/termcolor@v0.3.0":   "ISC",
		"go/example.com/Shapes@v1.0.0":      "Apache-2.0 OR MIT",
		"go/example.com/oldproto@v0.1.0":    "unknown",
		"npm/tiny-router@3.2.4":             "MIT",
		"npm/left-pad-lite@1.0.1":           "MIT",
		"npm/chart-kit@2.1.3":               "Apache-2.0",
		"npm/color-math@1.0.6":              "ISC",
		"npm/svg-path-lite@0.4.2":           "BSD-2-Clause",
		"npm/pdf-forge@0.8.1":               "GPL-3.0-only",
		"npm/font-subset@2.0.0":             "OFL-1.1 OR MIT",
		"npm/sync-store@4.0.2":              "MPL-2.0",
		"npm/dual-codec@1.5.0":              "MIT OR GPL-3.0-only",
		"npm/@example/icons@1.0.4":          "Unlicense",
		"npm/mystery-utils@0.0.3":           "unknown",
		"pypi/requests-lite@2.1.0":          "Apache-2.0",
		"pypi/urllib-mini@1.26.18":          "MIT",
		"pypi/certifi-lite@2024.2.2":        "MPL-2.0",
		"pypi/tabulate-x@0.9.0":             "MIT",
		"pypi/qtbind@5.15.0":                "GPL-3.0-only",
		"pypi/sip-lite@6.7.12":              "BSD-3-Clause",
		"pypi/chardet-mini@4.0.0":           "LGPL-2.0-or-later",
		"pypi/unknownpkg@0.1":               "unknown",
	}
	for id, lic := range want {
		p := res.Package(id)
		if p == nil {
			t.Errorf("%s missing", id)
			continue
		}
		if p.License != lic {
			t.Errorf("%s license %q (%s), want %q", id, p.License, p.Source, lic)
		}
	}
	if len(res.Packages) != len(want) {
		var ids []string
		for _, p := range res.Packages {
			ids = append(ids, p.ID)
		}
		t.Errorf("%d packages, want %d: %v", len(res.Packages), len(want), ids)
	}
}

func TestDemoProject(t *testing.T) {
	res := demo(t)
	if res.Project != "ledger-web" || res.ProjectLicense != "MIT" || res.ProjectCategory != spdx.Permissive {
		t.Errorf("project %q license %q (%s)", res.Project, res.ProjectLicense, res.ProjectCategory)
	}
	if !strings.HasPrefix(res.LicenseSource, "LICENSE") {
		t.Errorf("project license source %q", res.LicenseSource)
	}
	if eco := res.Ecosystems(); len(eco) != 3 || eco[0] != Go || eco[2] != PyPI {
		t.Errorf("ecosystems %v", eco)
	}
	if !res.ScannedAt.Equal(time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)) {
		t.Errorf("scanned at %v", res.ScannedAt)
	}
	if len(res.Warnings) != 0 {
		t.Errorf("warnings: %v", res.Warnings)
	}
}

func TestDemoTree(t *testing.T) {
	res := demo(t)
	goRoot := res.Roots[0]
	if goRoot.Name != "example.com/ledger-demo" || len(goRoot.Requires) != 4 {
		t.Errorf("go root %+v", goRoot)
	}
	netkit := res.Package("go/example.com/netkit@v0.9.2")
	if strings.Join(netkit.Requires, ",") != "go/example.com/bytepool@v1.1.0,go/example.com/ringbuf@v0.2.0" {
		t.Errorf("netkit requires %v", netkit.Requires)
	}
	// fastjson asks for bytepool v1.0.2; the main module selected v1.1.0.
	fj := res.Package("go/example.com/fastjson@v1.4.0")
	if len(fj.Requires) != 1 || fj.Requires[0] != "go/example.com/bytepool@v1.1.0" {
		t.Errorf("fastjson requires %v", fj.Requires)
	}
	if p := res.Package("go/example.com/bytepool@v1.1.0"); p.Direct || p.Depth != 2 {
		t.Errorf("bytepool direct %v depth %d", p.Direct, p.Depth)
	}
	pdf := res.Package("npm/pdf-forge@0.8.1")
	if strings.Join(pdf.Requires, ",") != "npm/color-math@1.0.6,npm/font-subset@2.0.0" {
		t.Errorf("pdf-forge requires %v", pdf.Requires)
	}
	if got := strings.Join(res.PathTo("npm/font-subset@2.0.0"), " > "); got != "ledger-web > pdf-forge > font-subset" {
		t.Errorf("path %q", got)
	}
	if got := strings.Join(res.PathTo("pypi/sip-lite@6.7.12"), " > "); got != "demo > qtbind > sip-lite" {
		t.Errorf("path %q", got)
	}
	if res.PathTo("npm/nope@1") != nil {
		t.Error("path to a missing package")
	}
}

func TestDemoSources(t *testing.T) {
	res := demo(t)
	cases := map[string]string{
		"npm/svg-path-lite@0.4.2":        "LICENSE.txt (key phrase, 100% text match)",
		"npm/chart-kit@2.1.3":            "package.json license field",
		"npm/@example/icons@1.0.4":       "LICENSE.md (key phrase, 100% text match)",
		"pypi/qtbind@5.15.0":             "METADATA classifier",
		"pypi/certifi-lite@2024.2.2":     "METADATA License field",
		"pypi/requests-lite@2.1.0":       "METADATA License-Expression",
		"go/example.com/Shapes@v1.0.0":   "2 license files",
		"go/example.com/oldproto@v0.1.0": "module not in vendor/ or the module cache",
		"npm/mystery-utils@0.0.3":        "no license field or license file",
	}
	for id, src := range cases {
		if p := res.Package(id); p == nil || p.Source != src {
			t.Errorf("%s source %q, want %q", id, p.Source, src)
		}
	}
	if p := res.Package("pypi/sip-lite@6.7.12"); p.LicenseFile != "site-packages/sip_lite-6.7.12.dist-info/LICENSE" {
		t.Errorf("sip-lite license file %q", p.LicenseFile)
	}
	if p := res.Package("go/example.com/termcolor@v0.3.0"); p.LicenseFile != "$GOMODCACHE/example.com/termcolor@v0.3.0/LICENSE.md" {
		t.Errorf("termcolor license file %q", p.LicenseFile)
	}
	if p := res.Package("npm/font-subset@2.0.0"); p.Confidence != 0.5 || p.Category != spdx.Permissive {
		t.Errorf("font-subset confidence %.2f category %s", p.Confidence, p.Category)
	}
	if p := res.Package("npm/@example/icons@1.0.4"); p.PURL != "pkg:npm/%40example/icons@1.0.4" {
		t.Errorf("purl %q", p.PURL)
	}
}

func TestCounts(t *testing.T) {
	res := demo(t)
	c := res.CategoryCounts()
	if c[spdx.Permissive] != 17 || c[spdx.WeakCopyleft] != 4 || c[spdx.StrongCopyleft] != 2 || c[spdx.NetworkCopyleft] != 1 || c[spdx.Unknown] != 3 {
		t.Errorf("category counts %v", c)
	}
	lc := res.LicenseCounts()
	if lc[0].License != "MIT" || lc[0].Count != 5 {
		t.Errorf("top license %+v", lc[0])
	}
}

func TestDevDependencies(t *testing.T) {
	res, err := Run(Options{Dir: filepath.Join("..", "..", "testdata", "demo"), GoModCache: filepath.Join("..", "..", "testdata", "gomodcache"), IncludeDev: true, ProjectLicense: "Apache 2.0"})
	if err != nil {
		t.Fatal(err)
	}
	p := res.Package("npm/test-runner@9.1.0")
	if p == nil || !p.Dev || !p.Direct {
		t.Errorf("test-runner %+v", p)
	}
	if res.ProjectLicense != "Apache-2.0" {
		t.Errorf("override: %q", res.ProjectLicense)
	}
}

func TestMissingInstallsAndErrors(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Run(Options{Dir: dir}); !errors.Is(err, ErrNoManifest) {
		t.Errorf("empty dir: %v", err)
	}
	write("package.json", `{"name":"x","dependencies":{"a":"^1.0.0"}}`)
	write("requirements.txt", "b==2.0\n")
	res, err := Run(Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if p := res.Package("npm/a@1.0.0"); p == nil || p.License != UnknownLicense || p.Source != "not installed in node_modules" {
		t.Errorf("a: %+v", p)
	}
	if len(res.Warnings) != 1 || res.ProjectLicense != "" || res.ProjectCategory != spdx.Unknown {
		t.Errorf("warnings %v license %q", res.Warnings, res.ProjectLicense)
	}
	write("package.json", `{`)
	if _, err := Run(Options{Dir: dir}); err == nil || !strings.Contains(err.Error(), "package.json") {
		t.Errorf("broken package.json: %v", err)
	}
	if _, err := Run(Options{Dir: filepath.Join(dir, "nope")}); err == nil {
		t.Error("missing dir accepted")
	}
}

func TestDefaultsAndHelpers(t *testing.T) {
	t.Setenv("GOMODCACHE", "/x/mod")
	if DefaultGoModCache() != "/x/mod" {
		t.Error("GOMODCACHE ignored")
	}
	t.Setenv("GOMODCACHE", "")
	t.Setenv("GOPATH", filepath.Join("g1")+string(os.PathListSeparator)+"g2")
	if DefaultGoModCache() != filepath.Join("g1", "pkg", "mod") {
		t.Errorf("GOPATH: %s", DefaultGoModCache())
	}
	if FindSitePackages(filepath.Join("..", "..", "testdata", "demo")) == "" {
		t.Error("demo venv not found")
	}
	for name, want := range map[string]bool{"LICENSE": true, "license.md": true, "COPYING": true, "LICENSE-MIT": true, "licenses.go": false, "README": false} {
		if isLicenseFile(name) != want {
			t.Errorf("isLicenseFile(%q) != %v", name, want)
		}
	}
	if purl(PyPI, "Chardet_Mini", "4.0") != "pkg:pypi/chardet-mini@4.0" || purl(Go, "example.com/a", "v1") != "pkg:golang/example.com/a@v1" {
		t.Error("purl")
	}
	a := Stamp(Options{Dir: filepath.Join("..", "..", "testdata", "demo")})
	if !strings.Contains(a, "go.mod:") || strings.Contains(a, "go.mod:-") {
		t.Errorf("stamp %q", a)
	}
}
