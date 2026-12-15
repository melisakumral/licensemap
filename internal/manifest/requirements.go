package manifest

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// PyRequirement is one line of a requirements file.
type PyRequirement struct {
	Name    string // as written
	Spec    string // version specifier, e.g. "==2.1.0" or ">=1,<2"
	Version string // set when the specifier pins one version with ==
	Line    int
	File    string
}

// Opener opens a requirements file named by an "-r" line, relative to the
// file that names it.
type Opener func(name string) (io.ReadCloser, error)

var reqName = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(.*)$`)

// ParseRequirements reads a requirements.txt file. Comments, blank lines,
// pip options, editable installs and URLs are skipped; "-r other.txt" and
// "--requirement other.txt" are followed through open when it is not nil.
func ParseRequirements(r io.Reader, file string, open Opener) ([]PyRequirement, error) {
	return parseRequirements(r, file, open, map[string]bool{file: true})
}

func parseRequirements(r io.Reader, file string, open Opener, seen map[string]bool) ([]PyRequirement, error) {
	var out []PyRequirement
	sc := bufio.NewScanner(r)
	n := 0
	pending := ""
	for sc.Scan() {
		n++
		line := sc.Text()
		if strings.HasSuffix(line, "\\") {
			pending += strings.TrimSuffix(line, "\\") + " "
			continue
		}
		line = pending + line
		pending = ""
		if i := strings.Index(line, " #"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if inc, ok := includeTarget(line); ok {
			if open == nil || seen[inc] {
				continue
			}
			seen[inc] = true
			rc, err := open(inc)
			if err != nil {
				return nil, fmt.Errorf("%s line %d: %w", file, n, err)
			}
			sub, err := parseRequirements(rc, inc, open, seen)
			_ = rc.Close()
			if err != nil {
				return nil, err
			}
			out = append(out, sub...)
			continue
		}
		if strings.HasPrefix(line, "-") || strings.Contains(line, "://") {
			continue // pip options, editable installs, direct URLs
		}
		if i := strings.Index(line, ";"); i >= 0 {
			line = strings.TrimSpace(line[:i]) // environment marker
		}
		m := reqName.FindStringSubmatch(line)
		if m == nil {
			return nil, fmt.Errorf("%s line %d: cannot read requirement %q", file, n, line)
		}
		req := PyRequirement{Name: m[1], Spec: strings.ReplaceAll(m[3], " ", ""), Line: n, File: file}
		if strings.HasPrefix(req.Spec, "==") && !strings.ContainsAny(req.Spec[2:], ",*") {
			req.Version = req.Spec[2:]
		}
		out = append(out, req)
	}
	return out, sc.Err()
}

func includeTarget(line string) (string, bool) {
	for _, p := range []string{"-r ", "--requirement ", "--requirement="} {
		if strings.HasPrefix(line, p) {
			return strings.TrimSpace(line[len(p):]), true
		}
	}
	return "", false
}

// NormalizePyName applies the PEP 503 name normalization: lower case, with
// runs of "-", "_" and "." replaced by a single "-".
func NormalizePyName(s string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if r == '-' || r == '_' || r == '.' {
			if !dash {
				b.WriteByte('-')
			}
			dash = true
			continue
		}
		dash = false
		b.WriteRune(r)
	}
	return b.String()
}
