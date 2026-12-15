package scan

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Options configures a scan.
type Options struct {
	Dir            string // project directory
	GoModCache     string // module cache; empty means DefaultGoModCache
	SitePackages   string // Python site-packages; empty means FindSitePackages
	IncludeDev     bool   // follow npm devDependencies
	ProjectLicense string // overrides the detected project license
	LicenseSource  string // says where ProjectLicense came from (default "-project-license flag")
	Now            func() time.Time
}

// ErrNoManifest is returned when the directory has none of the supported
// manifests.
var ErrNoManifest = errors.New("no go.mod, package.json or requirements.txt found")

// Scanner runs one scan.
type Scanner struct {
	opts           Options
	projectFromNPM string
	nameFromNPM    string
}

// Run scans the project in opts.Dir.
func Run(opts Options) (*Result, error) {
	if opts.Dir == "" {
		opts.Dir = "."
	}
	abs, err := filepath.Abs(opts.Dir)
	if err != nil {
		return nil, err
	}
	opts.Dir = abs
	if !isDir(abs) {
		return nil, fmt.Errorf("%s is not a directory", abs)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	s := &Scanner{opts: opts}
	res := &Result{Dir: abs, ScannedAt: opts.Now().UTC().Truncate(time.Second)}
	steps := []struct {
		manifest string
		run      func(*Result) error
	}{
		{"go.mod", s.scanGo},
		{"package.json", s.scanNode},
		{"requirements.txt", s.scanPython},
	}
	seen := false
	for _, st := range steps {
		if !fileExists(filepath.Join(abs, st.manifest)) {
			continue
		}
		seen = true
		if err := st.run(res); err != nil {
			return nil, fmt.Errorf("%s: %w", st.manifest, err)
		}
	}
	if !seen {
		return nil, ErrNoManifest
	}
	s.projectLicense(res)
	res.Project = s.projectName(res)
	res.finish()
	return res, nil
}

// projectLicense picks the project's own license: the override, then the
// project's license file, then the package.json license field.
func (s *Scanner) projectLicense(res *Result) {
	if s.opts.ProjectLicense != "" {
		src := s.opts.LicenseSource
		if src == "" {
			src = "-project-license flag"
		}
		res.ProjectLicense, res.LicenseSource = s.opts.ProjectLicense, src
		if f, ok := fromField(s.opts.ProjectLicense, src); ok {
			res.ProjectLicense = f.license
		}
		return
	}
	if f, ok := fromFiles(s.opts.Dir, "."); ok && f.license != UnknownLicense {
		res.ProjectLicense, res.LicenseSource = f.license, f.source
		return
	}
	if f, ok := fromField(s.projectFromNPM, "package.json license field"); ok {
		res.ProjectLicense, res.LicenseSource = f.license, f.source
		return
	}
	res.LicenseSource = "no license file in the project"
}

func (s *Scanner) projectName(res *Result) string {
	if s.nameFromNPM != "" {
		return s.nameFromNPM
	}
	for _, r := range res.Roots {
		if r.Ecosystem == Go && r.Name != "" {
			return filepath.Base(filepath.FromSlash(r.Name))
		}
	}
	return filepath.Base(s.opts.Dir)
}

// Stamp summarizes the modification times and sizes of the manifests and
// install directories, so a watcher can tell when to rescan.
func Stamp(opts Options) string {
	dir := opts.Dir
	out := ""
	for _, name := range []string{"go.mod", "package.json", "requirements.txt", "LICENSE", "node_modules"} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			out += name + ":-;"
			continue
		}
		out += fmt.Sprintf("%s:%d:%d;", name, fi.ModTime().UnixNano(), fi.Size())
	}
	return out
}

func fileExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir()
}
