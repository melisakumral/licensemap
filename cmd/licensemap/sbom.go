package main

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"time"

	"github.com/melisakumral/licensemap/internal/sbom"
)

func init() {
	register(command{
		name:    "sbom",
		usage:   "sbom [flags] [dir]",
		summary: "write an SPDX 2.3 or CycloneDX 1.5 JSON SBOM",
		run:     runSBOM,
	})
}

// createdTime picks the document creation time: -created, then
// SOURCE_DATE_EPOCH (for reproducible builds), else zero (scan time).
func createdTime(flagValue string) (time.Time, error) {
	if flagValue != "" {
		t, err := time.Parse(time.RFC3339, flagValue)
		if err != nil {
			return time.Time{}, fmt.Errorf("-created: want RFC 3339 like 2026-12-15T09:00:00Z: %w", err)
		}
		return t, nil
	}
	if v := os.Getenv("SOURCE_DATE_EPOCH"); v != "" {
		sec, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return time.Time{}, fmt.Errorf("SOURCE_DATE_EPOCH: %w", err)
		}
		return time.Unix(sec, 0).UTC(), nil
	}
	return time.Time{}, nil
}

func runSBOM(args []string, stdout, stderr io.Writer) error {
	var c common
	fs := newFlagSet("sbom", stderr)
	c.bind(fs)
	format := fs.String("format", "spdx", "SBOM format: spdx (SPDX 2.3 JSON) or cyclonedx (CycloneDX 1.5 JSON)")
	out := fs.String("o", "", "write to this file instead of standard output")
	created := fs.String("created", "", "document creation time, RFC 3339 (default: $SOURCE_DATE_EPOCH, else now)")
	namespace := fs.String("namespace", "https://example.com/spdxdocs", "base URI of the SPDX document namespace")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if err := c.positional(pos); err != nil {
		return err
	}
	f, err := sbom.ParseFormat(*format)
	if err != nil {
		return err
	}
	when, err := createdTime(*created)
	if err != nil {
		return err
	}
	res, _, err := c.load()
	if err != nil {
		return err
	}
	w, closeOut, err := createOutput(*out, stdout)
	if err != nil {
		return err
	}
	if err := sbom.Write(w, f, res, sbom.Options{Created: when, ToolVersion: version, Namespace: *namespace}); err != nil {
		_ = closeOut()
		return err
	}
	if err := closeOut(); err != nil {
		return err
	}
	if *out != "" && *out != "-" {
		_, _ = fmt.Fprintf(stderr, "wrote %s SBOM with %d packages to %s\n", f, len(res.Packages), *out)
	}
	return nil
}
