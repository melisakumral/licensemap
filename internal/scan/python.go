package scan

import (
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/melisakumral/licensemap/internal/manifest"
	"github.com/melisakumral/licensemap/internal/spdx"
)

// FindSitePackages looks for a virtual environment inside dir (.venv,
// venv or env, with the Unix or Windows layout) and returns its
// site-packages directory.
func FindSitePackages(dir string) string {
	for _, env := range []string{".venv", "venv", "env"} {
		if d := filepath.Join(dir, env, "Lib", "site-packages"); isDir(d) {
			return d
		}
		matches, _ := filepath.Glob(filepath.Join(dir, env, "lib", "python*", "site-packages"))
		sort.Strings(matches)
		if len(matches) > 0 {
			return matches[len(matches)-1]
		}
	}
	return ""
}

type dist struct {
	dir  string
	meta *manifest.PyMetadata
}

type pyScanner struct {
	dir   string
	site  string
	dists map[string]*dist // normalized name -> installed distribution
	res   *Result
	byKey map[string]string // normalized name -> package ID
}

func (s *Scanner) scanPython(res *Result) error {
	reqPath := filepath.Join(s.opts.Dir, "requirements.txt")
	f, err := os.Open(reqPath) // #nosec G304 -- the manifest of the scanned project
	if err != nil {
		return err
	}
	open := func(name string) (io.ReadCloser, error) {
		return os.Open(filepath.Join(s.opts.Dir, filepath.FromSlash(name))) // #nosec G304 -- included requirements file
	}
	reqs, err := manifest.ParseRequirements(f, "requirements.txt", open)
	_ = f.Close()
	if err != nil {
		return err
	}
	site := s.opts.SitePackages
	if site == "" {
		site = FindSitePackages(s.opts.Dir)
	}
	p := &pyScanner{dir: s.opts.Dir, site: site, dists: map[string]*dist{}, res: res, byKey: map[string]string{}}
	p.index()
	root := Root{Ecosystem: PyPI, Name: filepath.Base(s.opts.Dir), Manifest: "requirements.txt"}
	for _, r := range reqs {
		root.Requires = append(root.Requires, p.visit(r.Name, r.Version, true))
	}
	if site == "" && len(reqs) > 0 {
		res.Warnings = append(res.Warnings, "requirements.txt: no virtual environment found; pass -site-packages to read installed metadata")
	}
	res.Roots = append(res.Roots, root)
	return nil
}

// index reads every *.dist-info directory in site-packages.
func (p *pyScanner) index() {
	if p.site == "" {
		return
	}
	entries, err := os.ReadDir(p.site)
	if err != nil {
		p.res.Warnings = append(p.res.Warnings, "site-packages: "+err.Error())
		return
	}
	for _, e := range entries {
		if !e.IsDir() || !strings.HasSuffix(e.Name(), ".dist-info") {
			continue
		}
		dir := filepath.Join(p.site, e.Name())
		f, err := os.Open(filepath.Join(dir, "METADATA")) // #nosec G304 -- inside site-packages
		if err != nil {
			continue
		}
		m, err := manifest.ParseMetadata(f)
		_ = f.Close()
		if err != nil || m.Name == "" {
			continue
		}
		p.dists[manifest.NormalizePyName(m.Name)] = &dist{dir: dir, meta: m}
	}
}

func (p *pyScanner) visit(name, pinned string, direct bool) string {
	key := manifest.NormalizePyName(name)
	if id, ok := p.byKey[key]; ok {
		if direct {
			p.res.Package(id).Direct = true
		}
		return id
	}
	d := p.dists[key]
	version := pinned
	if d != nil && d.meta.Version != "" {
		version = d.meta.Version
		name = d.meta.Name
	}
	id := packageID(PyPI, name, version)
	pkg := &Package{ID: id, Ecosystem: PyPI, Name: name, Version: version, Direct: direct, PURL: purl(PyPI, name, version)}
	p.byKey[key] = id
	p.res.Packages = append(p.res.Packages, pkg)
	p.res.index = nil
	if d == nil {
		pkg.License, pkg.Source = UnknownLicense, "not installed in site-packages"
		return id
	}
	p.license(pkg, d)
	for _, r := range d.meta.Requires {
		pkg.Requires = append(pkg.Requires, p.visit(r, "", false))
	}
	return id
}

func (p *pyScanner) license(pkg *Package, d *dist) {
	m := d.meta
	// Display paths name the dist-info directory, not the full venv path.
	rel := "site-packages/" + filepath.Base(d.dir)
	lf, haveFile := fromFiles(d.dir, rel)
	if !haveFile {
		lf, haveFile = fromFiles(filepath.Join(d.dir, "licenses"), rel+"/licenses")
	}
	if haveFile {
		pkg.LicenseFile = lf.file
	}
	if f, ok := fromField(m.LicenseExpression, "METADATA License-Expression"); ok {
		pkg.Declared = m.LicenseExpression
		pkg.License, pkg.Source, pkg.Confidence = f.license, f.source, f.confidence
		return
	}
	var ids []string
	for _, c := range m.Classifiers {
		if id, ok := spdx.FromClassifier(c); ok && !contains(ids, id) {
			ids = append(ids, id)
		}
	}
	if len(ids) > 0 {
		pkg.Declared = strings.Join(ids, " OR ")
		pkg.License, pkg.Source, pkg.Confidence = pkg.Declared, "METADATA classifier", 0.95
		return
	}
	// The License field often holds the whole license text; only a short
	// value is a name.
	if len(m.License) < 80 && !strings.Contains(m.License, "\n") {
		if f, ok := fromField(m.License, "METADATA License field"); ok && f.confidence == 1 {
			pkg.Declared = m.License
			pkg.License, pkg.Source, pkg.Confidence = f.license, f.source, 0.9
			return
		}
	}
	if haveFile && lf.license != UnknownLicense {
		pkg.License, pkg.Source, pkg.Confidence = lf.license, lf.source, lf.confidence
		return
	}
	pkg.License, pkg.Source = UnknownLicense, "no license metadata or license file"
}
