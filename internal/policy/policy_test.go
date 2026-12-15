package policy

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/melisakumral/licensemap/internal/compat"
	"github.com/melisakumral/licensemap/internal/scan"
)

func demo(t *testing.T) *scan.Result {
	t.Helper()
	res, err := scan.Run(scan.Options{
		Dir:        filepath.Join("..", "..", "testdata", "demo"),
		GoModCache: filepath.Join("..", "..", "testdata", "gomodcache"),
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestParse(t *testing.T) {
	p, err := Parse([]byte(`{"project_license": "MIT", "allow": ["permissive", "MPL 2.0"], "deny": ["Network copyleft", "GPLv3"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(p.Allow, ",") != "permissive,MPL-2.0" || strings.Join(p.Deny, ",") != "network-copyleft,GPL-3.0-only" {
		t.Errorf("allow %v deny %v", p.Allow, p.Deny)
	}
	if !p.UnknownFails() {
		t.Error("unknown licenses should fail by default")
	}
	f := false
	p.FailOnUnknown = &f
	if p.UnknownFails() {
		t.Error("fail_on_unknown false ignored")
	}
}

func TestParseErrors(t *testing.T) {
	cases := map[string]string{
		`{"deny": ["Viral-1.0"]}`:            "neither a known SPDX identifier",
		`{"denny": ["MIT"]}`:                 "unknown field",
		`{"exceptions": [{"package": "x"}]}`: "reason is required",
		`{"exceptions": [{"reason": "y"}]}`:  "package is required",
		`{"project_license": "MIT OR"}`:      "project_license",
		`[`:                                  "policy",
	}
	for in, want := range cases {
		_, err := Parse([]byte(in))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Parse(%s) error %v, want %q", in, err, want)
		}
	}
	if _, err := Parse([]byte(`{"allow": ["LicenseRef-internal"]}`)); err != nil {
		t.Errorf("LicenseRef rejected: %v", err)
	}
}

func TestEvaluateDemoPolicy(t *testing.T) {
	p, err := Load(filepath.Join("..", "..", "testdata", "demo", DefaultFile))
	if err != nil {
		t.Fatal(err)
	}
	rep := Evaluate(p, demo(t))
	if rep.ProjectLicense != "MIT" || rep.Checked != 27 {
		t.Errorf("project %q checked %d", rep.ProjectLicense, rep.Checked)
	}
	got := map[string][]string{}
	for _, f := range rep.Findings {
		got[f.Package] = append(got[f.Package], f.Rule+":"+string(f.Severity))
	}
	want := map[string]string{
		"go/example.com/ledgerdb/v2@v2.3.1": "denied:error,incompatible:error",
		"npm/pdf-forge@0.8.1":               "incompatible:error",
		"pypi/qtbind@5.15.0":                "incompatible:error",
		"npm/mystery-utils@0.0.3":           "unknown:error",
		"pypi/unknownpkg@0.1":               "unknown:error",
		"go/example.com/ringbuf@v0.2.0":     "conditional:warning",
		"npm/sync-store@4.0.2":              "conditional:warning",
		"pypi/certifi-lite@2024.2.2":        "conditional:warning",
		"pypi/chardet-mini@4.0.0":           "conditional:warning",
		"go/example.com/oldproto@v0.1.0":    "exception:info",
	}
	for id, w := range want {
		if strings.Join(got[id], ",") != w {
			t.Errorf("%s: %v, want %s", id, got[id], w)
		}
	}
	if len(got) != len(want) {
		t.Errorf("findings for %d packages, want %d: %v", len(got), len(want), got)
	}
	if rep.Errors != 6 || rep.Warnings != 4 || rep.Excepted != 1 {
		t.Errorf("errors %d warnings %d excepted %d", rep.Errors, rep.Warnings, rep.Excepted)
	}
	if rep.Passed(false) {
		t.Error("demo should fail the check")
	}
	if rep.Findings[0].Severity != Error || len(rep.Findings[0].Path) < 2 {
		t.Errorf("first finding %+v", rep.Findings[0])
	}
	if v := rep.Verdicts["npm/dual-codec@1.5.0"]; v.Level != compat.OK || v.Chosen != "MIT" {
		t.Errorf("dual-codec verdict %+v", v)
	}
	if w := rep.Worst(); w["go/example.com/ledgerdb/v2@v2.3.1"] != Error || w["npm/sync-store@4.0.2"] != Warning {
		t.Errorf("worst %v", w)
	}
}

func TestEvaluateOptions(t *testing.T) {
	res := demo(t)
	f := false
	p := &Policy{Allow: []string{"permissive"}, FailOnUnknown: &f, FailOnConditional: true}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	rep := Evaluate(p, res)
	rules := map[string]int{}
	for _, fd := range rep.Findings {
		rules[fd.Rule+":"+string(fd.Severity)]++
	}
	if rules["not-allowed:error"] != 7 || rules["conditional:error"] != 4 || rules["unknown:warning"] != 3 {
		t.Errorf("rules %v", rules)
	}
	// A dual license passes the allow list if one choice is allowed.
	for _, fd := range rep.Findings {
		if fd.Name == "dual-codec" || fd.Name == "font-subset" {
			t.Errorf("unexpected finding %+v", fd)
		}
	}
	rep = Evaluate(&Policy{ProjectLicense: "GPL-3.0-or-later"}, res)
	for _, fd := range rep.Findings {
		if fd.Name == "pdf-forge" || fd.Name == "qtbind" {
			t.Errorf("GPL dependency flagged in a GPL project: %+v", fd)
		}
	}
	if rep.ProjectLicense != "GPL-3.0-or-later" {
		t.Errorf("project %q", rep.ProjectLicense)
	}
	if !Evaluate(nil, &scan.Result{}).Passed(true) {
		t.Error("empty result should pass")
	}
}

func TestExceptionNeedsMatchingLicense(t *testing.T) {
	res := demo(t)
	p := &Policy{Exceptions: []Exception{{Package: "pdf-forge", License: "GPL-2.0-only", Reason: "old review"}}}
	rep := Evaluate(p, res)
	if rep.Excepted != 0 {
		t.Error("exception applied although the license changed")
	}
	p.Exceptions[0].License = "GPL-3.0-only"
	if rep := Evaluate(p, res); rep.Excepted != 1 {
		t.Errorf("excepted %d", rep.Excepted)
	}
}
