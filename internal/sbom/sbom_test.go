package sbom

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/melisakumral/licensemap/internal/scan"
)

var created = time.Date(2026, 12, 15, 9, 30, 0, 0, time.UTC)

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

func decode(t *testing.T, write func(*bytes.Buffer) error) map[string]any {
	t.Helper()
	var b bytes.Buffer
	if err := write(&b); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b.Bytes(), &m); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	return m
}

func TestSPDXDocument(t *testing.T) {
	res := demo(t)
	o := Options{Created: created, ToolVersion: "v0.1.0"}
	doc := decode(t, func(b *bytes.Buffer) error { return WriteSPDX(b, res, o) })
	for k, want := range map[string]string{"spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT", "name": "ledger-web"} {
		if doc[k] != want {
			t.Errorf("%s = %v, want %s", k, doc[k], want)
		}
	}
	ci := doc["creationInfo"].(map[string]any)
	if ci["created"] != "2026-12-15T09:30:00Z" || ci["creators"].([]any)[0] != "Tool: licensemap-v0.1.0" {
		t.Errorf("creationInfo %v", ci)
	}
	if !strings.HasPrefix(doc["documentNamespace"].(string), "https://example.com/spdxdocs/ledger-web-") {
		t.Errorf("namespace %v", doc["documentNamespace"])
	}
	pkgs := doc["packages"].([]any)
	if len(pkgs) != len(res.Packages)+1 {
		t.Fatalf("%d packages", len(pkgs))
	}
	idRE := regexp.MustCompile(`^SPDXRef-[A-Za-z0-9.-]+$`)
	byName := map[string]map[string]any{}
	for _, p := range pkgs {
		m := p.(map[string]any)
		if !idRE.MatchString(m["SPDXID"].(string)) {
			t.Errorf("bad SPDXID %v", m["SPDXID"])
		}
		for _, k := range []string{"name", "downloadLocation", "licenseConcluded", "licenseDeclared", "copyrightText"} {
			if _, ok := m[k]; !ok {
				t.Errorf("%v lacks %s", m["name"], k)
			}
		}
		byName[m["name"].(string)] = m
	}
	cases := map[string]string{
		"ledger-web":    "MIT",
		"mystery-utils": "NOASSERTION",
		"font-subset":   "NOASSERTION", // OFL-1.1 is not in the catalog
		"dual-codec":    "MIT OR GPL-3.0-only",
		"pdf-forge":     "GPL-3.0-only",
	}
	for name, lic := range cases {
		if got := byName[name]["licenseConcluded"]; got != lic {
			t.Errorf("%s licenseConcluded %v, want %s", name, got, lic)
		}
	}
	if byName["svg-path-lite"]["licenseDeclared"] != "NOASSERTION" || byName["chart-kit"]["licenseDeclared"] != "Apache-2.0" {
		t.Error("declared licenses")
	}
	ref := byName["pdf-forge"]["externalRefs"].([]any)[0].(map[string]any)
	if ref["referenceType"] != "purl" || ref["referenceLocator"] != "pkg:npm/pdf-forge@0.8.1" {
		t.Errorf("externalRefs %v", ref)
	}
	rels := doc["relationships"].([]any)
	var describes, depends int
	for _, r := range rels {
		switch r.(map[string]any)["relationshipType"] {
		case "DESCRIBES":
			describes++
		case "DEPENDS_ON":
			depends++
		}
	}
	if describes != 1 || depends < len(res.Packages) {
		t.Errorf("describes %d depends %d", describes, depends)
	}
}

func TestCycloneDXDocument(t *testing.T) {
	res := demo(t)
	doc := decode(t, func(b *bytes.Buffer) error { return WriteCycloneDX(b, res, Options{Created: created}) })
	if doc["bomFormat"] != "CycloneDX" || doc["specVersion"] != "1.5" || doc["version"] != float64(1) {
		t.Errorf("header %v %v %v", doc["bomFormat"], doc["specVersion"], doc["version"])
	}
	if !regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(doc["serialNumber"].(string)) {
		t.Errorf("serial %v", doc["serialNumber"])
	}
	md := doc["metadata"].(map[string]any)
	if md["timestamp"] != "2026-12-15T09:30:00Z" {
		t.Errorf("timestamp %v", md["timestamp"])
	}
	comps := doc["components"].([]any)
	if len(comps) != len(res.Packages) {
		t.Fatalf("%d components", len(comps))
	}
	byName := map[string]map[string]any{}
	refs := map[string]bool{"root": true}
	for _, c := range comps {
		m := c.(map[string]any)
		byName[m["name"].(string)] = m
		refs[m["bom-ref"].(string)] = true
	}
	lic := func(name string) any {
		l, ok := byName[name]["licenses"].([]any)
		if !ok {
			return nil
		}
		return l[0]
	}
	if got := lic("chart-kit").(map[string]any)["license"].(map[string]any)["id"]; got != "Apache-2.0" {
		t.Errorf("chart-kit license %v", got)
	}
	if got := lic("dual-codec").(map[string]any)["expression"]; got != "MIT OR GPL-3.0-only" {
		t.Errorf("dual-codec expression %v", got)
	}
	if lic("mystery-utils") != nil {
		t.Error("unknown license should be omitted")
	}
	deps := doc["dependencies"].([]any)
	if len(deps) != len(res.Packages)+1 {
		t.Errorf("%d dependency entries", len(deps))
	}
	for _, d := range deps {
		m := d.(map[string]any)
		if !refs[m["ref"].(string)] {
			t.Errorf("dangling ref %v", m["ref"])
		}
		for _, on := range m["dependsOn"].([]any) {
			if !refs[on.(string)] {
				t.Errorf("dangling dependsOn %v", on)
			}
		}
	}
}

func TestDeterministic(t *testing.T) {
	res := demo(t)
	for _, f := range []Format{FormatSPDX, FormatCycloneDX} {
		var a, b bytes.Buffer
		if err := Write(&a, f, res, Options{Created: created}); err != nil {
			t.Fatal(err)
		}
		if err := Write(&b, f, demo(t), Options{Created: created}); err != nil {
			t.Fatal(err)
		}
		if a.String() != b.String() {
			t.Errorf("%s output differs between runs", f)
		}
	}
}

func TestParseFormat(t *testing.T) {
	for in, want := range map[string]Format{"spdx": FormatSPDX, "spdx-json": FormatSPDX, "cyclonedx": FormatCycloneDX, "cdx": FormatCycloneDX} {
		if got, err := ParseFormat(in); err != nil || got != want {
			t.Errorf("ParseFormat(%q) = %v, %v", in, got, err)
		}
	}
	if _, err := ParseFormat("xml"); err == nil {
		t.Error("xml accepted")
	}
}

func TestHelpers(t *testing.T) {
	if spdxID("SPDXRef-Package-", "npm/@example/icons@1.0.4") != "SPDXRef-Package-npm--example-icons-1.0.4" {
		t.Error(spdxID("SPDXRef-Package-", "npm/@example/icons@1.0.4"))
	}
	if spdxLicense("Apache 2.0") != "Apache-2.0" || spdxLicense("") != "NOASSERTION" || spdxLicense("((") != "NOASSERTION" {
		t.Error("spdxLicense")
	}
	if l := cdxLicenses("Custom-EULA"); l[0].License.Name != "Custom-EULA" {
		t.Errorf("cdx custom %+v", l[0])
	}
	if l := cdxLicenses("GPL-2.0-only WITH Classpath-exception-2.0"); l[0].Expression == "" {
		t.Errorf("cdx WITH %+v", l[0])
	}
	empty := &scan.Result{Project: "x"}
	if !(Options{}).created(empty).Equal(time.Unix(0, 0).UTC()) {
		t.Error("zero time fallback")
	}
}
