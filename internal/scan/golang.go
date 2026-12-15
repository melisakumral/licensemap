package scan

import (
	"os"
	"path/filepath"

	"github.com/melisakumral/licensemap/internal/manifest"
)

// DefaultGoModCache returns $GOMODCACHE, else $GOPATH/pkg/mod, else
// ~/go/pkg/mod, the way the go command picks it.
func DefaultGoModCache() string {
	if v := os.Getenv("GOMODCACHE"); v != "" {
		return v
	}
	if gp := os.Getenv("GOPATH"); gp != "" {
		return filepath.Join(filepath.SplitList(gp)[0], "pkg", "mod")
	}
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, "go", "pkg", "mod")
	}
	return ""
}

type goScanner struct {
	dir      string
	modCache string
	mod      *manifest.GoMod
	selected map[string]string // module path -> version chosen by the main module
	res      *Result
}

func (s *Scanner) scanGo(res *Result) error {
	path := filepath.Join(s.opts.Dir, "go.mod")
	f, err := os.Open(path) // #nosec G304 -- the manifest of the scanned project
	if err != nil {
		return err
	}
	mod, err := manifest.ParseGoMod(f)
	_ = f.Close()
	if err != nil {
		return err
	}
	g := &goScanner{dir: s.opts.Dir, modCache: s.opts.GoModCache, mod: mod, selected: map[string]string{}, res: res}
	if g.modCache == "" {
		g.modCache = DefaultGoModCache()
	}
	root := Root{Ecosystem: Go, Name: mod.Module, Manifest: "go.mod"}
	if root.Name == "" {
		root.Name = filepath.Base(s.opts.Dir)
	}
	for _, r := range mod.Require {
		g.selected[r.Path] = r.Version
	}
	reached := map[string]bool{}
	pkgs := map[string]*Package{}
	for _, r := range mod.Require {
		p := g.resolve(r)
		pkgs[r.Path] = p
		res.Packages = append(res.Packages, p)
		if !r.Indirect {
			root.Requires = append(root.Requires, p.ID)
		}
	}
	// Edges come from each dependency's own go.mod, pointing at the
	// version the main module selected.
	for _, r := range mod.Require {
		for _, dep := range g.requiresOf(r.Path, r.Version) {
			if c, ok := pkgs[dep]; ok && dep != r.Path {
				pkgs[r.Path].Requires = append(pkgs[r.Path].Requires, c.ID)
				reached[dep] = true
			}
		}
	}
	// Indirect modules that no dependency's go.mod mentions still ship in
	// the build list; hang them off the root so they stay visible.
	for _, r := range mod.Require {
		if r.Indirect && !reached[r.Path] {
			root.Requires = append(root.Requires, pkgs[r.Path].ID)
		}
	}
	res.Roots = append(res.Roots, root)
	return nil
}

// moduleDir finds the source of a module: a local replacement, the vendor
// directory, or the module cache. It returns the directory and its path
// relative to the project for display.
func (g *goScanner) moduleDir(path, version string) (string, string, bool) {
	if rp, ok := g.mod.Replacement(path, version); ok {
		if rp.NewVersion == "" {
			d := rp.New
			if !filepath.IsAbs(d) {
				d = filepath.Join(g.dir, d)
			}
			return d, relTo(g.dir, d), isDir(d)
		}
		path, version = rp.New, rp.NewVersion
	}
	if v := filepath.Join(g.dir, "vendor", filepath.FromSlash(path)); isDir(v) {
		return v, relTo(g.dir, v), true
	}
	if g.modCache == "" {
		return "", "", false
	}
	esc := manifest.EscapePath(path) + "@" + manifest.EscapePath(version)
	d := filepath.Join(g.modCache, filepath.FromSlash(esc))
	return d, "$GOMODCACHE/" + esc, isDir(d)
}

func (g *goScanner) resolve(r manifest.GoRequire) *Package {
	p := &Package{
		ID:        packageID(Go, r.Path, r.Version),
		Ecosystem: Go,
		Name:      r.Path,
		Version:   r.Version,
		Direct:    !r.Indirect,
		PURL:      purl(Go, r.Path, r.Version),
	}
	dir, rel, ok := g.moduleDir(r.Path, r.Version)
	if !ok {
		p.License, p.Source = UnknownLicense, "module not in vendor/ or the module cache"
		return p
	}
	if f, ok := fromFiles(dir, rel); ok {
		p.License, p.Source, p.Confidence, p.LicenseFile = f.license, f.source, f.confidence, f.file
		return p
	}
	p.License, p.Source = UnknownLicense, "no license file in "+rel
	return p
}

// requiresOf lists the modules a dependency's go.mod requires. It reads
// the extracted module, or the .mod file the go command keeps in the
// download cache when the source is not extracted.
func (g *goScanner) requiresOf(path, version string) []string {
	var candidates []string
	if dir, _, ok := g.moduleDir(path, version); ok {
		candidates = append(candidates, filepath.Join(dir, "go.mod"))
	}
	if g.modCache != "" {
		candidates = append(candidates, filepath.Join(g.modCache, "cache", "download",
			filepath.FromSlash(manifest.EscapePath(path)), "@v", manifest.EscapePath(version)+".mod"))
	}
	for _, c := range candidates {
		f, err := os.Open(c) // #nosec G304 -- inside the module cache or the project
		if err != nil {
			continue
		}
		m, err := manifest.ParseGoMod(f)
		_ = f.Close()
		if err != nil {
			continue
		}
		var out []string
		for _, r := range m.Require {
			out = append(out, r.Path)
		}
		return out
	}
	return nil
}

func isDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}
