package scan

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/melisakumral/licensemap/internal/manifest"
)

type nodeScanner struct {
	dir  string
	dev  bool
	res  *Result
	byID map[string]*Package
	// visited maps an installed package directory to its package ID, so a
	// package reached twice is resolved once and cycles end.
	visited map[string]string
}

func (s *Scanner) scanNode(res *Result) error {
	b, err := os.ReadFile(filepath.Join(s.opts.Dir, "package.json"))
	if err != nil {
		return err
	}
	pj, err := manifest.ParsePackageJSON(b)
	if err != nil {
		return err
	}
	n := &nodeScanner{dir: s.opts.Dir, dev: s.opts.IncludeDev, res: res, byID: map[string]*Package{}, visited: map[string]string{}}
	root := Root{Ecosystem: NPM, Name: pj.Name, Manifest: "package.json"}
	if root.Name == "" {
		root.Name = filepath.Base(s.opts.Dir)
	}
	for _, d := range pj.Deps(s.opts.IncludeDev) {
		id := n.visit(d, s.opts.Dir, true)
		root.Requires = append(root.Requires, id)
	}
	res.Roots = append(res.Roots, root)
	if s.projectFromNPM == "" {
		s.projectFromNPM = pj.License
	}
	if s.nameFromNPM == "" {
		s.nameFromNPM = pj.Name
	}
	return nil
}

// find locates name the way Node does: node_modules next to the requiring
// package, then in each parent directory up to the project root.
func (n *nodeScanner) find(name, from string) (string, bool) {
	for dir := from; ; {
		cand := filepath.Join(dir, "node_modules", filepath.FromSlash(name))
		if fileExists(filepath.Join(cand, "package.json")) {
			return cand, true
		}
		if dir == n.dir || len(dir) <= len(n.dir) {
			return "", false
		}
		parent := filepath.Dir(dir)
		if filepath.Base(parent) == "node_modules" {
			parent = filepath.Dir(parent)
		}
		if strings.HasPrefix(filepath.Base(parent), "@") { // scoped package directory
			parent = filepath.Dir(filepath.Dir(parent))
		}
		if parent == dir {
			return "", false
		}
		dir = parent
	}
}

func (n *nodeScanner) visit(d manifest.NPMDep, from string, direct bool) string {
	dir, ok := n.find(d.Name, from)
	if !ok {
		version := manifest.PinnedVersion(d.Spec)
		id := packageID(NPM, d.Name, version)
		if p, seen := n.byID[id]; seen {
			p.Direct = p.Direct || direct
			return id
		}
		p := &Package{
			ID: id, Ecosystem: NPM, Name: d.Name, Version: version, Direct: direct, Dev: d.Dev,
			License: UnknownLicense, Source: "not installed in node_modules",
			PURL: purl(NPM, d.Name, version),
		}
		n.byID[id] = p
		n.res.Packages = append(n.res.Packages, p)
		return id
	}
	if id, seen := n.visited[dir]; seen {
		if direct {
			n.byID[id].Direct = true
		}
		return id
	}
	b, err := os.ReadFile(filepath.Join(dir, "package.json")) // #nosec G304 -- inside node_modules
	var pj *manifest.PackageJSON
	if err == nil {
		pj, err = manifest.ParsePackageJSON(b)
	}
	if err != nil {
		pj = &manifest.PackageJSON{Name: d.Name, Version: manifest.PinnedVersion(d.Spec)}
		n.res.Warnings = append(n.res.Warnings, relTo(n.dir, dir)+": "+err.Error())
	}
	id := packageID(NPM, d.Name, pj.Version)
	if p, dup := n.byID[id]; dup { // the same version installed twice
		n.visited[dir] = id
		p.Direct = p.Direct || direct
		return id
	}
	rel := relTo(n.dir, dir)
	p := &Package{
		ID: id, Ecosystem: NPM, Name: d.Name, Version: pj.Version, Direct: direct, Dev: d.Dev,
		Declared: pj.License, PURL: purl(NPM, d.Name, pj.Version),
	}
	n.visited[dir] = id
	n.byID[id] = p
	n.res.Packages = append(n.res.Packages, p)
	n.license(p, pj, dir, rel)
	for _, child := range pj.Deps(false) {
		child.Dev = d.Dev
		p.Requires = append(p.Requires, n.visit(child, dir, false))
	}
	return id
}

func (n *nodeScanner) license(p *Package, pj *manifest.PackageJSON, dir, rel string) {
	if file, ok := manifest.SeeLicenseIn(pj.License); ok {
		if m, ok := identifyFile(filepath.Join(dir, filepath.FromSlash(file))); ok {
			p.License, p.Confidence = m.License, m.Confidence
			p.Source = describe(file, m)
			p.LicenseFile = rel + "/" + file
			return
		}
	}
	if f, ok := fromField(pj.License, "package.json license field"); ok {
		p.License, p.Source, p.Confidence = f.license, f.source, f.confidence
		if lf, ok := fromFiles(dir, rel); ok {
			p.LicenseFile = lf.file
		}
		return
	}
	if f, ok := fromFiles(dir, rel); ok {
		p.License, p.Source, p.Confidence, p.LicenseFile = f.license, f.source, f.confidence, f.file
		return
	}
	p.License, p.Source = UnknownLicense, "no license field or license file"
}
