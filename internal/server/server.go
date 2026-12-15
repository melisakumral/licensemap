// Package server hosts the licensemap dashboard: the embedded UI, a JSON
// API, SBOM downloads and a server-sent event stream, behind a token guard.
package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/melisakumral/licensemap/internal/policy"
	"github.com/melisakumral/licensemap/internal/sbom"
)

// TokenHeader carries the access token on API requests.
const TokenHeader = "X-Licensemap-Token" // #nosec G101 -- a header name, not a secret

// Config configures a Server.
type Config struct {
	Addr        string
	Token       string // random when empty
	AllowRemote bool
	// Scan runs a scan. It is called at start, when Stamp changes and on
	// a rescan request.
	Scan func() (Snapshot, error)
	// Stamp summarizes the watched files; empty disables watching.
	Stamp       func() string
	Poll        time.Duration // watch interval (default 2s)
	Heartbeat   time.Duration // SSE keep-alive interval (default 20s)
	ToolVersion string
	Logger      *slog.Logger
}

// Server is the dashboard server.
type Server struct {
	cfg Config

	mu      sync.RWMutex
	snap    Snapshot
	scanErr string
	version int
	history []HistoryPoint
	subs    map[chan string]struct{}
}

// New validates the configuration and runs the first scan.
func New(cfg Config) (*Server, error) {
	if cfg.Scan == nil {
		return nil, errors.New("server: no scan function")
	}
	if err := CheckBind(cfg.Addr, cfg.AllowRemote); err != nil {
		return nil, err
	}
	if cfg.Token == "" {
		t, err := NewToken()
		if err != nil {
			return nil, err
		}
		cfg.Token = t
	}
	if cfg.Poll <= 0 {
		cfg.Poll = 2 * time.Second
	}
	if cfg.Heartbeat <= 0 {
		cfg.Heartbeat = 20 * time.Second
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	s := &Server{cfg: cfg, subs: map[chan string]struct{}{}}
	s.rescan()
	return s, nil
}

// Token returns the access token.
func (s *Server) Token() string { return s.cfg.Token }

// NewToken returns a random 128-bit hex token.
func NewToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// CheckBind refuses non-loopback listen addresses unless allowRemote is set.
func CheckBind(addr string, allowRemote bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("listen address %q: %w", addr, err)
	}
	if allowRemote || host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("refusing to listen on %q: the dashboard binds to loopback only; pass -allow-remote to expose it", addr)
	}
	return nil
}

// rescan runs the scan, keeps the previous snapshot on failure and tells
// every connected dashboard.
func (s *Server) rescan() {
	snap, err := s.cfg.Scan()
	s.mu.Lock()
	s.version++
	if err != nil {
		s.scanErr = err.Error()
	} else {
		s.snap, s.scanErr = snap, ""
		rep := policy.Evaluate(snap.Policy, snap.Result)
		s.history = append(s.history, HistoryPoint{
			At: snap.Result.ScannedAt, Packages: len(snap.Result.Packages),
			Errors: rep.Errors, Warnings: rep.Warnings,
		})
		if len(s.history) > 30 {
			s.history = s.history[len(s.history)-30:]
		}
	}
	v := s.version
	s.mu.Unlock()
	if err != nil {
		s.cfg.Logger.Warn("scan failed", "err", err)
	} else {
		s.cfg.Logger.Info("scanned", "packages", len(snap.Result.Packages), "version", v)
	}
	s.broadcast(fmt.Sprintf("event: state\ndata: {\"version\":%d}\n\n", v))
}

func (s *Server) broadcast(msg string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for ch := range s.subs {
		select {
		case ch <- msg:
		default: // a slow client misses an event and catches up on the next
		}
	}
}

// State builds the current dashboard state.
func (s *Server) State() State {
	s.mu.RLock()
	snap, errText, v := s.snap, s.scanErr, s.version
	hist := append([]HistoryPoint(nil), s.history...)
	s.mu.RUnlock()
	st := BuildState(snap)
	st.Version, st.Error, st.History, st.ToolVersion = v, errText, hist, s.cfg.ToolVersion
	return st
}

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	sub, err := fs.Sub(uiFS, "ui")
	if err != nil {
		panic(err) // the embedded tree is fixed at build time
	}
	mux.Handle("GET /", http.FileServer(http.FS(sub)))
	mux.Handle("GET /api/state", s.guard(http.HandlerFunc(s.handleState)))
	mux.Handle("GET /api/sbom", s.guard(http.HandlerFunc(s.handleSBOM)))
	mux.Handle("POST /api/rescan", s.guard(http.HandlerFunc(s.handleRescan)))
	mux.Handle("GET /api/events", s.guard(http.HandlerFunc(s.handleEvents)))
	return headers(mux)
}

func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-cache")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

// guard accepts the token from the header, a bearer token or, for
// EventSource and download links which cannot set headers, the token query
// parameter.
func (s *Server) guard(next http.Handler) http.Handler {
	want := []byte(s.cfg.Token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get(TokenHeader)
		if got == "" {
			got = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		}
		if got == "" {
			got = r.URL.Query().Get("token")
		}
		if subtle.ConstantTimeCompare([]byte(got), want) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing or wrong token"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) handleState(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.State())
}

func (s *Server) handleRescan(w http.ResponseWriter, _ *http.Request) {
	s.rescan()
	s.mu.RLock()
	v, e := s.version, s.scanErr
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{"version": v, "error": e})
}

func (s *Server) handleSBOM(w http.ResponseWriter, r *http.Request) {
	f, err := sbom.ParseFormat(r.URL.Query().Get("format"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.mu.RLock()
	res := s.snap.Result
	s.mu.RUnlock()
	if res == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "no scan yet"})
		return
	}
	var buf bytes.Buffer
	if err := sbom.Write(&buf, f, res, sbom.Options{ToolVersion: s.cfg.ToolVersion}); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if r.URL.Query().Get("download") == "1" {
		name := fmt.Sprintf("%s.%s.json", safeName(res.Project), f)
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	}
	_, _ = w.Write(buf.Bytes())
}

// safeName keeps a file name to letters, digits, "-", "_" and ".".
func safeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	if b.Len() == 0 {
		return "sbom"
	}
	return b.String()
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Connection", "keep-alive")
	ch := make(chan string, 4)
	s.mu.Lock()
	s.subs[ch] = struct{}{}
	v := s.version
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.subs, ch)
		s.mu.Unlock()
	}()
	_, _ = fmt.Fprintf(w, "retry: 3000\nevent: state\ndata: {\"version\":%d}\n\n", v)
	fl.Flush()
	beat := time.NewTicker(s.cfg.Heartbeat)
	defer beat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case msg := <-ch:
			_, _ = fmt.Fprint(w, msg)
		case <-beat.C:
			_, _ = fmt.Fprint(w, ": keep-alive\n\n")
		}
		fl.Flush()
	}
}

// Watch polls Stamp and rescans when it changes. It returns when ctx is
// done.
func (s *Server) Watch(ctx context.Context) {
	if s.cfg.Stamp == nil {
		return
	}
	last := s.cfg.Stamp()
	t := time.NewTicker(s.cfg.Poll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if cur := s.cfg.Stamp(); cur != last {
				last = cur
				s.rescan()
			}
		}
	}
}

// Serve serves on ln until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	go s.Watch(ctx)
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		shut, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
		return nil
	}
}
