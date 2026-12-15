// Package manifest parses the dependency manifests licensemap reads:
// go.mod, package.json, requirements.txt and Python METADATA files. The
// parsers are pure; finding the files is the scan package's job.
package manifest

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// GoMod is the part of a go.mod file that matters for licenses.
type GoMod struct {
	Module  string
	Go      string
	Require []GoRequire
	Replace []GoReplace
}

// GoRequire is one required module.
type GoRequire struct {
	Path     string
	Version  string
	Indirect bool
}

// GoReplace is one replace directive. New is a module path, or a local
// directory when NewVersion is empty.
type GoReplace struct {
	Old        string
	OldVersion string
	New        string
	NewVersion string
}

// ParseGoMod reads a go.mod file.
func ParseGoMod(r io.Reader) (*GoMod, error) {
	m := &GoMod{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	block := ""
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		comment := ""
		if i := strings.Index(line, "//"); i >= 0 {
			comment = strings.TrimSpace(line[i+2:])
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		if block != "" {
			if line == ")" {
				block = ""
				continue
			}
			if err := m.directive(block, fields(line), comment); err != nil {
				return nil, fmt.Errorf("go.mod line %d: %w", n, err)
			}
			continue
		}
		f := fields(line)
		if len(f) == 2 && f[1] == "(" {
			block = f[0]
			continue
		}
		if err := m.directive(f[0], f[1:], comment); err != nil {
			return nil, fmt.Errorf("go.mod line %d: %w", n, err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if block != "" {
		return nil, fmt.Errorf("go.mod: unterminated %s block", block)
	}
	return m, nil
}

func (m *GoMod) directive(verb string, args []string, comment string) error {
	switch verb {
	case "module":
		if len(args) != 1 {
			return fmt.Errorf("module needs one path")
		}
		m.Module = args[0]
	case "go":
		if len(args) == 1 {
			m.Go = args[0]
		}
	case "require":
		if len(args) != 2 {
			return fmt.Errorf("require needs a path and a version")
		}
		m.Require = append(m.Require, GoRequire{
			Path:     args[0],
			Version:  args[1],
			Indirect: comment == "indirect" || strings.HasPrefix(comment, "indirect;"),
		})
	case "replace":
		arrow := -1
		for i, a := range args {
			if a == "=>" {
				arrow = i
			}
		}
		if arrow < 1 || arrow == len(args)-1 {
			return fmt.Errorf("replace needs old => new")
		}
		rp := GoReplace{Old: args[0], New: args[arrow+1]}
		if arrow == 2 {
			rp.OldVersion = args[1]
		}
		if len(args) > arrow+2 {
			rp.NewVersion = args[arrow+2]
		}
		m.Replace = append(m.Replace, rp)
	}
	// toolchain, exclude, retract, godebug and tool do not affect licenses.
	return nil
}

// fields splits a go.mod line, unquoting quoted paths.
func fields(line string) []string {
	f := strings.Fields(line)
	for i, s := range f {
		if len(s) >= 2 && (s[0] == '"' || s[0] == '`') {
			if u, err := strconv.Unquote(s); err == nil {
				f[i] = u
			}
		}
	}
	return f
}

// Replacement returns the replace directive that applies to path@version.
func (m *GoMod) Replacement(path, version string) (GoReplace, bool) {
	var found GoReplace
	ok := false
	for _, r := range m.Replace {
		if r.Old != path {
			continue
		}
		if r.OldVersion == version {
			return r, true
		}
		if r.OldVersion == "" {
			found, ok = r, true
		}
	}
	return found, ok
}

// EscapePath applies the module cache case encoding: every upper-case
// letter becomes "!" and its lower-case form.
func EscapePath(p string) string {
	var b strings.Builder
	for _, r := range p {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			b.WriteRune(r + ('a' - 'A'))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
