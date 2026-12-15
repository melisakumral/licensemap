package server

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/melisakumral/licensemap/internal/policy"
	"github.com/melisakumral/licensemap/internal/scan"
)

func demoScan() (Snapshot, error) {
	dir := filepath.Join("..", "..", "testdata", "demo")
	p, err := policy.Load(filepath.Join(dir, policy.DefaultFile))
	if err != nil {
		return Snapshot{}, err
	}
	res, err := scan.Run(scan.Options{Dir: dir, GoModCache: filepath.Join("..", "..", "testdata", "gomodcache"), ProjectLicense: p.ProjectLicense})
	if err != nil {
		return Snapshot{}, err
	}
	return Snapshot{Result: res, Policy: p, PolicyPath: ".licensemap.json"}, nil
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func newTestServer(t *testing.T, cfg Config) *Server {
	t.Helper()
	if cfg.Addr == "" {
		cfg.Addr = "127.0.0.1:0"
	}
	if cfg.Token == "" {
		cfg.Token = "secret"
	}
	if cfg.Scan == nil {
		cfg.Scan = demoScan
	}
	cfg.Logger = quiet()
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestCheckBind(t *testing.T) {
	for _, a := range []string{"127.0.0.1:7979", "[::1]:80", "localhost:1"} {
		if err := CheckBind(a, false); err != nil {
			t.Errorf("%s: %v", a, err)
		}
	}
	for _, a := range []string{"0.0.0.0:7979", ":7979", "192.0.2.10:80", "example.com:80"} {
		if err := CheckBind(a, false); err == nil || !strings.Contains(err.Error(), "-allow-remote") {
			t.Errorf("%s should be refused, got %v", a, err)
		}
		if err := CheckBind(a, true); err != nil {
			t.Errorf("%s with allow-remote: %v", a, err)
		}
	}
	if err := CheckBind("nonsense", true); err == nil {
		t.Error("malformed address accepted")
	}
}

func TestNew(t *testing.T) {
	if _, err := New(Config{Addr: "0.0.0.0:1", Scan: demoScan}); err == nil {
		t.Error("remote bind accepted without AllowRemote")
	}
	if _, err := New(Config{Addr: "127.0.0.1:1"}); err == nil {
		t.Error("missing scan function accepted")
	}
	s, err := New(Config{Addr: "127.0.0.1:1", Scan: demoScan, Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Token()) != 32 {
		t.Errorf("token %q", s.Token())
	}
}

func get(t *testing.T, h http.Handler, path string, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestTokenGuardAndHeaders(t *testing.T) {
	h := newTestServer(t, Config{}).Handler()
	if rec := get(t, h, "/api/state", nil); rec.Code != http.StatusUnauthorized {
		t.Errorf("no token: %d", rec.Code)
	}
	if rec := get(t, h, "/api/state", map[string]string{TokenHeader: "wrong"}); rec.Code != http.StatusUnauthorized {
		t.Errorf("wrong token: %d", rec.Code)
	}
	for _, hdr := range []map[string]string{{TokenHeader: "secret"}, {"Authorization": "Bearer secret"}} {
		if rec := get(t, h, "/api/state", hdr); rec.Code != http.StatusOK {
			t.Errorf("%v: %d", hdr, rec.Code)
		}
	}
	rec := get(t, h, "/api/state?token=secret", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("query token: %d", rec.Code)
	}
	if rec.Header().Get("Cache-Control") != "no-cache" || !strings.Contains(rec.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Errorf("headers %v", rec.Header())
	}
	// The static UI needs no token.
	page := get(t, h, "/", nil)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Dependency tree") {
		t.Errorf("index: %d", page.Code)
	}
	for _, f := range []string{"/app.js", "/tree.js", "/styles.css", "/favicon.svg"} {
		if rec := get(t, h, f, nil); rec.Code != http.StatusOK {
			t.Errorf("%s: %d", f, rec.Code)
		}
	}
}

func TestState(t *testing.T) {
	s := newTestServer(t, Config{ToolVersion: "v9"})
	rec := get(t, s.Handler(), "/api/state", map[string]string{TokenHeader: "secret"})
	var st State
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.Project != "ledger-web" || st.ProjectLicense != "MIT" || st.ToolVersion != "v9" || st.Version != 1 {
		t.Errorf("project %q license %q tool %q version %d", st.Project, st.ProjectLicense, st.ToolVersion, st.Version)
	}
	if len(st.Packages) != 27 || st.Errors != 6 || st.Warned != 4 || st.Excepted != 1 {
		t.Errorf("packages %d errors %d warned %d excepted %d", len(st.Packages), st.Errors, st.Warned, st.Excepted)
	}
	if len(st.Ecosystems) != 3 || st.Ecosystems[1].Ecosystem != scan.NPM || st.Ecosystems[1].Count != 11 {
		t.Errorf("ecosystems %+v", st.Ecosystems)
	}
	if len(st.Depths) != 2 || st.Depths[0] != 16 || st.Depths[1] != 11 {
		t.Errorf("depths %v", st.Depths)
	}
	if ids := st.Cells["permissive|strong-copyleft"]; len(ids) != 2 {
		t.Errorf("strong copyleft cell %v", ids)
	}
	if st.Tree == nil || len(st.Tree.Children) != 3 || len(st.History) != 1 {
		t.Errorf("tree %v history %v", st.Tree, st.History)
	}
	var pdf *PackageView
	for i := range st.Packages {
		if st.Packages[i].Name == "pdf-forge" {
			pdf = &st.Packages[i]
		}
	}
	if pdf == nil || pdf.Severity != "error" || pdf.Verdict.Level != "conflict" || strings.Join(pdf.Path, ">") != "ledger-web>pdf-forge" {
		t.Errorf("pdf-forge %+v", pdf)
	}
	if st.Policy.File != ".licensemap.json" || len(st.Policy.Deny) != 2 || !st.Policy.FailOnUnknown {
		t.Errorf("policy %+v", st.Policy)
	}
}

func TestEmptyState(t *testing.T) {
	st := BuildState(Snapshot{})
	if st.Packages == nil || st.Findings == nil || st.Licenses == nil || st.Ecosystems == nil || st.Roots == nil {
		t.Error("nil slices would render as null")
	}
}

func TestSBOMEndpoint(t *testing.T) {
	h := newTestServer(t, Config{}).Handler()
	rec := get(t, h, "/api/sbom?format=cyclonedx&download=1", map[string]string{TokenHeader: "secret"})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"bomFormat": "CycloneDX"`) {
		t.Fatalf("cyclonedx: %d", rec.Code)
	}
	if cd := rec.Header().Get("Content-Disposition"); cd != `attachment; filename="ledger-web.cyclonedx.json"` {
		t.Errorf("disposition %q", cd)
	}
	rec = get(t, h, "/api/sbom?format=spdx", map[string]string{TokenHeader: "secret"})
	if !strings.Contains(rec.Body.String(), `"spdxVersion": "SPDX-2.3"`) || rec.Header().Get("Content-Disposition") != "" {
		t.Error("spdx preview")
	}
	if rec := get(t, h, "/api/sbom?format=xml", map[string]string{TokenHeader: "secret"}); rec.Code != http.StatusBadRequest {
		t.Errorf("bad format: %d", rec.Code)
	}
	if safeName("a b/c") != "a-b-c" || safeName("") != "sbom" {
		t.Error("safeName")
	}
}

func TestRescanKeepsLastGoodResult(t *testing.T) {
	var fail atomic.Bool
	s := newTestServer(t, Config{Scan: func() (Snapshot, error) {
		if fail.Load() {
			return Snapshot{}, errors.New("package.json: unexpected end of JSON input")
		}
		return demoScan()
	}})
	fail.Store(true)
	req := httptest.NewRequest(http.MethodPost, "/api/rescan", nil)
	req.Header.Set(TokenHeader, "secret")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("rescan: %d", rec.Code)
	}
	st := s.State()
	if st.Version != 2 || !strings.Contains(st.Error, "package.json") || len(st.Packages) != 27 {
		t.Errorf("version %d error %q packages %d", st.Version, st.Error, len(st.Packages))
	}
	if get(t, s.Handler(), "/api/rescan", map[string]string{TokenHeader: "secret"}).Code == http.StatusOK {
		t.Error("GET rescan allowed")
	}
}

func TestEventsAndWatch(t *testing.T) {
	var stamp atomic.Int64
	s := newTestServer(t, Config{
		Stamp:     func() string { return string(rune('a' + stamp.Load())) },
		Poll:      20 * time.Millisecond,
		Heartbeat: 30 * time.Millisecond,
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	resp, err := http.Get("http://" + ln.Addr().String() + "/api/events?token=secret")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Errorf("content type %q", ct)
	}
	r := bufio.NewReader(resp.Body)
	want := []string{`data: {"version":1}`, ": keep-alive", `data: {"version":2}`}
	stampChanged := false
	deadline := time.Now().Add(5 * time.Second)
	for len(want) > 0 && time.Now().Before(deadline) {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		line = strings.TrimSpace(line)
		if line == want[0] {
			want = want[1:]
			if !stampChanged && len(want) == 1 {
				stamp.Store(1) // a manifest changed: expect a rescan
				stampChanged = true
			}
		}
	}
	if len(want) > 0 {
		t.Errorf("never saw %q", want)
	}
}
