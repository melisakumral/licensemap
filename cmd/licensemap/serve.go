package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/melisakumral/licensemap/internal/logging"
	"github.com/melisakumral/licensemap/internal/policy"
	"github.com/melisakumral/licensemap/internal/scan"
	"github.com/melisakumral/licensemap/internal/server"
)

func init() {
	register(command{
		name:    "serve",
		usage:   "serve [flags] [dir]",
		summary: "open the dashboard on 127.0.0.1 with live rescans",
		run:     runServe,
	})
}

// serveCtx lets tests stop the server; it is a signal context otherwise.
var serveCtx = func() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

// serveListening is called with the listener address once serving starts.
var serveListening = func(string) {}

func runServe(args []string, stdout, stderr io.Writer) error {
	var c common
	fs := newFlagSet("serve", stderr)
	c.bind(fs)
	addr := fs.String("addr", "127.0.0.1:7979", "listen address")
	token := fs.String("token", os.Getenv("LICENSEMAP_TOKEN"), "access token (default: $LICENSEMAP_TOKEN, else random and printed at start)")
	allowRemote := fs.Bool("allow-remote", false, "allow listening on a non-loopback address")
	level := fs.String("log-level", "info", "log level: debug, info, warn, error")
	asJSON := fs.Bool("log-json", false, "write logs as JSON")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if err := c.positional(pos); err != nil {
		return err
	}
	log, err := logging.New(stderr, *level, *asJSON)
	if err != nil {
		return err
	}
	// Fail early on a broken policy or an empty directory.
	if _, _, err := c.load(); err != nil {
		return err
	}
	srv, err := server.New(server.Config{
		Addr:        *addr,
		Token:       *token,
		AllowRemote: *allowRemote,
		ToolVersion: version,
		Logger:      log,
		Scan: func() (server.Snapshot, error) {
			p, path, err := c.loadPolicy()
			if err != nil {
				return server.Snapshot{}, err
			}
			res, err := scan.Run(c.options(p))
			if err != nil {
				return server.Snapshot{}, err
			}
			return server.Snapshot{Result: res, Policy: p, PolicyPath: path}, nil
		},
		Stamp: func() string {
			path := c.policyFile
			if path == "" {
				path = filepath.Join(c.dir, policy.DefaultFile)
			}
			st := scan.Stamp(scan.Options{Dir: c.dir})
			if fi, err := os.Stat(path); err == nil {
				st += fmt.Sprint(fi.ModTime().UnixNano(), fi.Size())
			}
			return st
		},
	})
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	url := fmt.Sprintf("http://%s/?token=%s#/overview", ln.Addr(), srv.Token())
	_, _ = fmt.Fprintf(stdout, "licensemap dashboard: %s\n", url)
	log.Info("serving", "addr", ln.Addr().String(), "dir", c.dir)
	serveListening(ln.Addr().String())
	ctx, stop := serveCtx()
	defer stop()
	return srv.Serve(ctx, ln)
}
