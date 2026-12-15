package scan

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/melisakumral/licensemap/internal/detect"
	"github.com/melisakumral/licensemap/internal/spdx"
)

// maxLicenseFile caps how much of a license file is read.
const maxLicenseFile = 512 * 1024

// found is a license worked out for one package.
type found struct {
	license    string
	source     string
	confidence float64
	file       string
}

// licenseFileNames reports whether a file name looks like a license file.
func isLicenseFile(name string) bool {
	n := strings.ToLower(name)
	for _, p := range []string{"license", "licence", "copying", "unlicense"} {
		if n == p || strings.HasPrefix(n, p+".") || strings.HasPrefix(n, p+"-") || strings.HasPrefix(n, p+"_") {
			return true
		}
	}
	return false
}

// fromFiles identifies the license from the license files in dir. Several
// files with different licenses (LICENSE-MIT and LICENSE-APACHE) mean the
// package is offered under either, so they are joined with OR.
func fromFiles(dir, rel string) (found, bool) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return found{}, false
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && isLicenseFile(e.Name()) {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	var ids []string
	var first found
	for _, n := range names {
		m, ok := identifyFile(filepath.Join(dir, n))
		if !ok {
			continue
		}
		if len(ids) == 0 {
			first = found{
				license:    m.License,
				confidence: m.Confidence,
				file:       filepath.ToSlash(filepath.Join(rel, n)),
				source:     describe(n, m),
			}
		}
		if !contains(ids, m.License) {
			ids = append(ids, m.License)
		}
	}
	if len(ids) == 0 {
		if len(names) > 0 {
			return found{
				license: UnknownLicense,
				source:  names[0] + " not recognized",
				file:    filepath.ToSlash(filepath.Join(rel, names[0])),
			}, true
		}
		return found{}, false
	}
	if len(ids) > 1 {
		first.license = strings.Join(ids, " OR ")
		first.source = fmt.Sprintf("%d license files", len(ids))
	}
	return first, true
}

func identifyFile(path string) (detect.Match, bool) {
	f, err := os.Open(path) // #nosec G304 G703 -- license files inside the scanned tree
	if err != nil {
		return detect.Match{}, false
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, maxLicenseFile)
	n, _ := f.Read(buf)
	return detect.Text(buf[:n])
}

func describe(file string, m detect.Match) string {
	switch m.Method {
	case detect.MethodTag:
		return file + " (SPDX tag)"
	case detect.MethodKeyPhrase:
		if m.Similarity > 0 {
			return fmt.Sprintf("%s (key phrase, %.0f%% text match)", file, m.Similarity*100)
		}
		return file + " (key phrase)"
	}
	return fmt.Sprintf("%s (%.0f%% text match)", file, m.Similarity*100)
}

// fromField reads a declared license value. It returns false for values
// that are not licenses (empty, "UNLICENSED", "SEE LICENSE IN ...").
func fromField(value, where string) (found, bool) {
	v := strings.TrimSpace(value)
	if v == "" || strings.EqualFold(v, "UNLICENSED") || strings.EqualFold(v, "UNKNOWN") {
		return found{}, false
	}
	e, err := spdx.Resolve(v)
	if err != nil {
		return found{}, false
	}
	conf := 1.0
	for _, id := range e.IDs() {
		if _, ok := spdx.Lookup(id); !ok {
			conf = 0.5
		}
	}
	return found{license: e.String(), source: where, confidence: conf}, true
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func relTo(base, path string) string {
	if r, err := filepath.Rel(base, path); err == nil {
		return filepath.ToSlash(r)
	}
	return filepath.ToSlash(path)
}
