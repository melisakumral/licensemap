package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var (
	demoDir  = filepath.Join("..", "..", "testdata", "demo")
	modCache = filepath.Join("..", "..", "testdata", "gomodcache")
)

func runCLI(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestUsageAndVersion(t *testing.T) {
	code, out, _ := runCLI()
	if code != 0 || !strings.Contains(out, "licensemap scan") || !strings.Contains(out, "Exit status") {
		t.Errorf("usage %d:\n%s", code, out)
	}
	if code, out, _ := runCLI("version"); code != 0 || !strings.HasPrefix(out, "licensemap dev") {
		t.Errorf("version %d %q", code, out)
	}
	if code, _, errs := runCLI("frobnicate"); code != 2 || !strings.Contains(errs, "unknown command") {
		t.Errorf("unknown command %d %q", code, errs)
	}
	if code, _, _ := runCLI("scan", "-h"); code != 0 {
		t.Errorf("scan -h exit %d", code)
	}
}

func TestScan(t *testing.T) {
	code, out, errs := runCLI("scan", "-gomodcache", modCache, demoDir)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	if !strings.Contains(out, "pdf-forge") || !strings.Contains(out, "COMPAT") || !strings.Contains(out, "27 packages") {
		t.Errorf("scan:\n%s", out)
	}
	code, out, _ = runCLI("scan", "-view", "tree", "-gomodcache", modCache, demoDir)
	if code != 0 || !strings.Contains(out, "[conflict]") || !strings.Contains(out, "oldproto v0.1.0  unknown  [excepted]") {
		t.Errorf("tree:\n%s", out)
	}
	code, out, _ = runCLI("scan", "-format", "json", "-dev", "-gomodcache", modCache, demoDir)
	var res struct {
		Packages []struct{ Name string } `json:"packages"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &res) != nil || len(res.Packages) != 28 {
		t.Errorf("json with dev: %d %d", code, len(res.Packages))
	}
	if code, _, errs := runCLI("scan", "-view", "graph", demoDir); code != 1 || !strings.Contains(errs, "-view") {
		t.Errorf("bad view %d %q", code, errs)
	}
	if code, _, _ := runCLI("scan", "-format", "xml", demoDir); code != 1 {
		t.Errorf("bad format %d", code)
	}
	if code, _, _ := runCLI("scan", "a", "b"); code != 1 {
		t.Errorf("two dirs %d", code)
	}
	if code, _, errs := runCLI("scan", t.TempDir()); code != 1 || !strings.Contains(errs, "no go.mod") {
		t.Errorf("empty dir %d %q", code, errs)
	}
}

func TestCheckExitCodes(t *testing.T) {
	code, out, _ := runCLI("check", "-gomodcache", modCache, demoDir)
	if code != exitPolicy || !strings.Contains(out, "6 errors, 4 warnings, 1 exception") {
		t.Errorf("check %d:\n%s", code, out)
	}
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("package.json", `{"name":"clean","license":"MIT","dependencies":{"a":"1.0.0","b":"1.0.0"}}`)
	if err := os.MkdirAll(filepath.Join(dir, "node_modules", "a"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "node_modules", "b"), 0o750); err != nil {
		t.Fatal(err)
	}
	write("node_modules/a/package.json", `{"name":"a","version":"1.0.0","license":"ISC"}`)
	write("node_modules/b/package.json", `{"name":"b","version":"1.0.0","license":"MPL-2.0"}`)
	if code, out, _ := runCLI("check", dir); code != 0 || !strings.Contains(out, "0 errors, 1 warning") {
		t.Errorf("clean project %d:\n%s", code, out)
	}
	if code, _, _ := runCLI("check", "-fail-on", "warning", dir); code != exitPolicy {
		t.Errorf("-fail-on warning exit %d", code)
	}
	write(".licensemap.json", `{"deny": ["weak-copyleft"]}`)
	if code, out, _ := runCLI("check", "-format", "markdown", dir); code != exitPolicy || !strings.Contains(out, "| error | denied |") {
		t.Errorf("policy file %d:\n%s", code, out)
	}
	if code, _, _ := runCLI("check", "-policy", "none", dir); code != 0 {
		t.Errorf("-policy none exit %d", code)
	}
	write("bad.json", `{"deny": ["nonsense-1.0"]}`)
	if code, _, errs := runCLI("check", "-policy", filepath.Join(dir, "bad.json"), dir); code != 1 || !strings.Contains(errs, "nonsense") {
		t.Errorf("bad policy %d %q", code, errs)
	}
	if code, _, _ := runCLI("check", "-fail-on", "info", dir); code != 1 {
		t.Errorf("bad -fail-on %d", code)
	}
	if code, out, _ := runCLI("check", "-project-license", "GPL-3.0-or-later", "-policy", "none", dir); code != 0 || !strings.Contains(out, "against GPL-3.0-or-later") {
		t.Errorf("project license flag %d:\n%s", code, out)
	}
}

func TestSBOM(t *testing.T) {
	code, out, errs := runCLI("sbom", "-created", "2026-12-15T09:00:00Z", "-gomodcache", modCache, demoDir)
	if code != 0 || !strings.Contains(out, `"spdxVersion": "SPDX-2.3"`) || !strings.Contains(out, `"created": "2026-12-15T09:00:00Z"`) {
		t.Errorf("spdx %d %s", code, errs)
	}
	file := filepath.Join(t.TempDir(), "bom.json")
	t.Setenv("SOURCE_DATE_EPOCH", "1797152400")
	code, _, errs = runCLI("sbom", "-format", "cyclonedx", "-o", file, "-gomodcache", modCache, demoDir)
	if code != 0 || !strings.Contains(errs, "wrote cyclonedx SBOM with 27 packages") {
		t.Fatalf("cyclonedx %d %q", code, errs)
	}
	b, err := os.ReadFile(file)
	if err != nil || !strings.Contains(string(b), `"timestamp": "2026-12-13T09:00:00Z"`) {
		t.Errorf("file: %v\n%.300s", err, b)
	}
	if code, _, _ := runCLI("sbom", "-format", "xml", demoDir); code != 1 {
		t.Errorf("bad format %d", code)
	}
	if code, _, _ := runCLI("sbom", "-created", "yesterday", demoDir); code != 1 {
		t.Errorf("bad -created %d", code)
	}
	t.Setenv("SOURCE_DATE_EPOCH", "soon")
	if code, _, _ := runCLI("sbom", demoDir); code != 1 {
		t.Errorf("bad SOURCE_DATE_EPOCH %d", code)
	}
}

func TestServe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	addrc := make(chan string, 1)
	oldCtx, oldListen := serveCtx, serveListening
	serveCtx = func() (context.Context, context.CancelFunc) { return ctx, cancel }
	serveListening = func(a string) { addrc <- a }
	defer func() { serveCtx, serveListening = oldCtx, oldListen }()

	done := make(chan int, 1)
	var out, errb bytes.Buffer
	go func() {
		done <- run([]string{"serve", "-addr", "127.0.0.1:0", "-token", "t0k", "-log-level", "warn", "-gomodcache", modCache, demoDir}, &out, &errb)
	}()
	var addr string
	select {
	case addr = <-addrc:
	case code := <-done:
		t.Fatalf("serve exited %d: %s", code, errb.String())
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not start")
	}
	req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/api/state", nil)
	req.Header.Set("X-Licensemap-Token", "t0k")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"project":"ledger-web"`) {
		t.Errorf("state %d %.200s", resp.StatusCode, body)
	}
	cancel()
	if code := <-done; code != 0 {
		t.Errorf("serve exit %d: %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "?token=t0k#/overview") {
		t.Errorf("stdout %q", out.String())
	}
	if code, _, errs := runCLI("serve", "-addr", "0.0.0.0:0", demoDir); code != 1 || !strings.Contains(errs, "-allow-remote") {
		t.Errorf("remote bind %d %q", code, errs)
	}
	if code, _, _ := runCLI("serve", "-log-level", "loud", demoDir); code != 1 {
		t.Errorf("bad log level %d", code)
	}
}
