// Package scan walks a project's manifests, follows each dependency to the
// files installed on disk (Go module cache or vendor directory,
// node_modules, Python site-packages) and works out the license of every
// package. It never touches the network.
package scan

import (
	"sort"
	"strings"
	"time"

	"github.com/melisakumral/licensemap/internal/spdx"
)

// Ecosystem names a package ecosystem.
type Ecosystem string

// Supported ecosystems.
const (
	Go   Ecosystem = "go"
	NPM  Ecosystem = "npm"
	PyPI Ecosystem = "pypi"
)

// UnknownLicense is the license value of a package whose license could not
// be found.
const UnknownLicense = "unknown"

// Package is one dependency.
type Package struct {
	ID          string        `json:"id"` // ecosystem/name@version
	Ecosystem   Ecosystem     `json:"ecosystem"`
	Name        string        `json:"name"`
	Version     string        `json:"version"`
	Direct      bool          `json:"direct"`
	Dev         bool          `json:"dev,omitempty"`
	License     string        `json:"license"` // SPDX expression or "unknown"
	Declared    string        `json:"declared,omitempty"`
	Category    spdx.Category `json:"category"`
	Source      string        `json:"source"` // where the license came from
	Confidence  float64       `json:"confidence"`
	LicenseFile string        `json:"license_file,omitempty"`
	PURL        string        `json:"purl"`
	Requires    []string      `json:"requires,omitempty"`
	Depth       int           `json:"depth"`
}

// Root is the top of one ecosystem's tree: the project as that manifest
// describes it.
type Root struct {
	Ecosystem Ecosystem `json:"ecosystem"`
	Name      string    `json:"name"`
	Manifest  string    `json:"manifest"`
	Requires  []string  `json:"requires"`
}

// Result is a scanned project.
type Result struct {
	Project         string        `json:"project"`
	Dir             string        `json:"dir"`
	ProjectLicense  string        `json:"project_license"`
	ProjectCategory spdx.Category `json:"project_category"`
	LicenseSource   string        `json:"project_license_source"`
	Roots           []Root        `json:"roots"`
	Packages        []*Package    `json:"packages"`
	Warnings        []string      `json:"warnings,omitempty"`
	ScannedAt       time.Time     `json:"scanned_at"`

	index map[string]*Package
}

// Package returns the package with the given ID, or nil.
func (r *Result) Package(id string) *Package {
	if r.index == nil {
		r.index = make(map[string]*Package, len(r.Packages))
		for _, p := range r.Packages {
			r.index[p.ID] = p
		}
	}
	return r.index[id]
}

// Ecosystems lists the ecosystems found, in a fixed order.
func (r *Result) Ecosystems() []Ecosystem {
	var out []Ecosystem
	for _, e := range []Ecosystem{Go, NPM, PyPI} {
		for _, root := range r.Roots {
			if root.Ecosystem == e {
				out = append(out, e)
				break
			}
		}
	}
	return out
}

// PathTo returns the names on the shortest path from a root to the
// package, the root's name first and the package last.
func (r *Result) PathTo(id string) []string {
	type step struct {
		id   string
		prev *step
	}
	for _, root := range r.Roots {
		seen := map[string]bool{}
		queue := make([]*step, 0, len(root.Requires))
		for _, c := range root.Requires {
			queue = append(queue, &step{id: c})
			seen[c] = true
		}
		for len(queue) > 0 {
			s := queue[0]
			queue = queue[1:]
			if s.id == id {
				var names []string
				for x := s; x != nil; x = x.prev {
					if p := r.Package(x.id); p != nil {
						names = append(names, p.Name)
					}
				}
				names = append(names, root.Name)
				for i, j := 0, len(names)-1; i < j; i, j = i+1, j-1 {
					names[i], names[j] = names[j], names[i]
				}
				return names
			}
			if p := r.Package(s.id); p != nil {
				for _, c := range p.Requires {
					if !seen[c] {
						seen[c] = true
						queue = append(queue, &step{id: c, prev: s})
					}
				}
			}
		}
	}
	return nil
}

// CategoryCounts counts packages per category.
func (r *Result) CategoryCounts() map[spdx.Category]int {
	m := map[spdx.Category]int{}
	for _, p := range r.Packages {
		m[p.Category]++
	}
	return m
}

// LicenseCounts counts packages per license expression, most used first.
func (r *Result) LicenseCounts() []LicenseCount {
	m := map[string]*LicenseCount{}
	for _, p := range r.Packages {
		lc := m[p.License]
		if lc == nil {
			lc = &LicenseCount{License: p.License, Category: p.Category}
			m[p.License] = lc
		}
		lc.Count++
		lc.Packages = append(lc.Packages, p.ID)
	}
	out := make([]LicenseCount, 0, len(m))
	for _, lc := range m {
		sort.Strings(lc.Packages)
		out = append(out, *lc)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].License < out[j].License
	})
	return out
}

// LicenseCount is one row of LicenseCounts.
type LicenseCount struct {
	License  string        `json:"license"`
	Category spdx.Category `json:"category"`
	Count    int           `json:"count"`
	Packages []string      `json:"packages"`
}

func packageID(e Ecosystem, name, version string) string {
	if version == "" {
		version = "unknown"
	}
	return string(e) + "/" + name + "@" + version
}

// purl builds a package URL (https://github.com/package-url/purl-spec).
func purl(e Ecosystem, name, version string) string {
	var typ string
	switch e {
	case Go:
		typ = "golang"
	case NPM:
		typ = "npm"
		name = strings.Replace(name, "@", "%40", 1)
	case PyPI:
		typ = "pypi"
		name = strings.ToLower(strings.ReplaceAll(name, "_", "-"))
	}
	p := "pkg:" + typ + "/" + name
	if version != "" {
		p += "@" + version
	}
	return p
}

// finish sorts packages, computes depths and the category of each license.
func (r *Result) finish() {
	sort.Slice(r.Packages, func(i, j int) bool { return r.Packages[i].ID < r.Packages[j].ID })
	r.index = nil
	for _, p := range r.Packages {
		sort.Strings(p.Requires)
		p.Requires = dedupe(p.Requires)
		p.Depth = 0
		if p.License == "" {
			p.License = UnknownLicense
		}
		p.Category = categoryOf(p.License)
	}
	for i := range r.Roots {
		sort.Strings(r.Roots[i].Requires)
		r.Roots[i].Requires = dedupe(r.Roots[i].Requires)
		level := r.Roots[i].Requires
		for depth := 1; len(level) > 0; depth++ {
			var next []string
			for _, id := range level {
				p := r.Package(id)
				if p == nil || (p.Depth != 0 && p.Depth <= depth) {
					continue
				}
				p.Depth = depth
				next = append(next, p.Requires...)
			}
			level = next
		}
	}
	if r.ProjectLicense != "" {
		r.ProjectCategory = categoryOf(r.ProjectLicense)
	} else {
		r.ProjectCategory = spdx.Unknown
	}
}

func categoryOf(license string) spdx.Category {
	if license == UnknownLicense {
		return spdx.Unknown
	}
	e, err := spdx.Resolve(license)
	if err != nil {
		return spdx.Unknown
	}
	return e.Category()
}

func dedupe(s []string) []string {
	out := s[:0]
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}
