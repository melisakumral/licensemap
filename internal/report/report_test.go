package report

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/melisakumral/licensemap/internal/policy"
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

func TestParseFormat(t *testing.T) {
	for in, want := range map[string]Format{"": Table, "table": Table, "JSON": JSON, "md": Markdown, "markdown": Markdown} {
		if got, err := ParseFormat(in); err != nil || got != want {
			t.Errorf("ParseFormat(%q) = %v %v", in, got, err)
		}
	}
	if _, err := ParseFormat("yaml"); err == nil {
		t.Error("yaml accepted")
	}
}

func TestPackagesTable(t *testing.T) {
	res := demo(t)
	rep := policy.Evaluate(nil, res)
	var b bytes.Buffer
	if err := Packages(&b, Table, res, rep.Verdicts); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"ECOSYSTEM", "COMPAT", "pdf-forge", "GPL-3.0-only", "conflict",
		"Project ledger-web, license MIT. 27 packages: 17 permissive, 4 weak copyleft, 2 strong copyleft, 1 network copyleft, 3 unknown."} {
		if !strings.Contains(out, want) {
			t.Errorf("table lacks %q:\n%s", want, out)
		}
	}
	b.Reset()
	if err := Packages(&b, Table, res, nil); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "COMPAT") {
		t.Error("compat column without verdicts")
	}
}

func TestPackagesMarkdownAndJSON(t *testing.T) {
	res := demo(t)
	var b bytes.Buffer
	if err := Packages(&b, Markdown, res, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "| npm | dual-codec | 1.5.0 | `MIT OR GPL-3.0-only` | Permissive |") {
		t.Errorf("markdown:\n%s", b.String())
	}
	b.Reset()
	if err := Packages(&b, JSON, res, nil); err != nil {
		t.Fatal(err)
	}
	var back scan.Result
	if err := json.Unmarshal(b.Bytes(), &back); err != nil || len(back.Packages) != 27 {
		t.Errorf("json: %v (%d packages)", err, len(back.Packages))
	}
}

func TestTree(t *testing.T) {
	res := demo(t)
	var b bytes.Buffer
	if err := Tree(&b, Table, res, map[string]string{"npm/pdf-forge@0.8.1": "conflict"}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"ledger-web (MIT)\n├── go go.mod\n",
		"│   ├── pdf-forge 0.8.1  GPL-3.0-only  [conflict]\n",
		"│   │   ├── color-math 1.0.6  ISC\n",
		"└── pypi requirements.txt\n",
		"    ├── qtbind 5.15.0  GPL-3.0-only\n    │   └── sip-lite 6.7.12  BSD-3-Clause\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("tree lacks %q:\n%s", want, out)
		}
	}
	b.Reset()
	if err := Tree(&b, Markdown, res, nil); err != nil || !strings.HasPrefix(b.String(), "# Dependency tree: ledger-web\n\n```\n") {
		t.Errorf("markdown tree: %v\n%s", err, b.String())
	}
}

func TestBuildTree(t *testing.T) {
	res := demo(t)
	tree := BuildTree(res)
	if tree.Name != "ledger-web" || len(tree.Children) != 3 {
		t.Fatalf("top %+v", tree)
	}
	var b bytes.Buffer
	if err := Tree(&b, JSON, res, nil); err != nil {
		t.Fatal(err)
	}
	var back TreeNode
	if err := json.Unmarshal(b.Bytes(), &back); err != nil || back.Children[1].Name != "ledger-web" {
		t.Errorf("json tree: %v %+v", err, back.Children)
	}
	// The go tree reaches bytepool through fastjson and netkit; the second
	// copy has no children of its own, so it is not marked repeated.
	count := 0
	var walk func(n *TreeNode)
	walk = func(n *TreeNode) {
		if n.Name == "example.com/bytepool" {
			count++
		}
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(tree)
	if count != 2 {
		t.Errorf("bytepool appears %d times", count)
	}
}

func TestCheckOutput(t *testing.T) {
	res := demo(t)
	p, err := policy.Load(filepath.Join("..", "..", "testdata", "demo", policy.DefaultFile))
	if err != nil {
		t.Fatal(err)
	}
	rep := policy.Evaluate(p, res)
	var b bytes.Buffer
	if err := Check(&b, Table, rep); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"SEVERITY", "error", "go/example.com/ledgerdb/v2@v2.3.1", "denied",
		"27 packages checked against MIT: 6 errors, 4 warnings, 1 exception."} {
		if !strings.Contains(out, want) {
			t.Errorf("check lacks %q:\n%s", want, out)
		}
	}
	b.Reset()
	if err := Check(&b, Markdown, rep); err != nil || !strings.Contains(b.String(), "ledger-web > pdf-forge") {
		t.Errorf("markdown check: %v\n%s", err, b.String())
	}
	b.Reset()
	if err := Check(&b, JSON, rep); err != nil {
		t.Fatal(err)
	}
	var back policy.Report
	if err := json.Unmarshal(b.Bytes(), &back); err != nil || back.Errors != 6 {
		t.Errorf("json check: %v %+v", err, back)
	}
	clean := policy.Report{Checked: 1}
	for _, f := range []Format{Table, Markdown} {
		b.Reset()
		_ = Check(&b, f, clean)
		if !strings.Contains(b.String(), "No findings.") {
			t.Errorf("%s: clean report:\n%s", f, b.String())
		}
	}
	if !strings.Contains(checkSummary(clean), "closed source") || plural(1, "error") != "1 error" {
		t.Error("summary wording")
	}
}
