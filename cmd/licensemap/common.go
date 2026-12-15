package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/melisakumral/licensemap/internal/policy"
	"github.com/melisakumral/licensemap/internal/scan"
)

// common holds the flags shared by every command.
type common struct {
	dir            string
	goModCache     string
	sitePackages   string
	dev            bool
	projectLicense string
	policyFile     string
}

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func (c *common) bind(fs *flag.FlagSet) {
	fs.StringVar(&c.dir, "dir", ".", "project directory (or give it as the argument)")
	fs.StringVar(&c.goModCache, "gomodcache", "", "Go module cache (default: $GOMODCACHE or $GOPATH/pkg/mod)")
	fs.StringVar(&c.sitePackages, "site-packages", "", "Python site-packages directory (default: .venv, venv or env in the project)")
	fs.BoolVar(&c.dev, "dev", false, "include npm devDependencies")
	fs.StringVar(&c.projectLicense, "project-license", "", "the project's own license (default: policy file, LICENSE file, package.json)")
	fs.StringVar(&c.policyFile, "policy", "", "policy file (default: "+policy.DefaultFile+" in the project if present; \"none\" to skip)")
}

// positional lets the project directory be given as the only argument.
func (c *common) positional(pos []string) error {
	switch len(pos) {
	case 0:
		return nil
	case 1:
		c.dir = pos[0]
		return nil
	}
	return fmt.Errorf("expected at most one project directory, got %d arguments", len(pos))
}

// loadPolicy reads the policy file. Without -policy, a policy file in the
// project directory is used when there is one.
func (c *common) loadPolicy() (*policy.Policy, string, error) {
	switch c.policyFile {
	case "none":
		return policy.Default(), "", nil
	case "":
		path := filepath.Join(c.dir, policy.DefaultFile)
		p, err := policy.Load(path)
		if errors.Is(err, fs.ErrNotExist) {
			return policy.Default(), "", nil
		}
		return p, path, err
	}
	p, err := policy.Load(c.policyFile)
	return p, c.policyFile, err
}

func (c *common) options(p *policy.Policy) scan.Options {
	o := scan.Options{
		Dir:            c.dir,
		GoModCache:     c.goModCache,
		SitePackages:   c.sitePackages,
		IncludeDev:     c.dev,
		ProjectLicense: c.projectLicense,
	}
	if o.ProjectLicense == "" && p != nil && p.ProjectLicense != "" {
		o.ProjectLicense, o.LicenseSource = p.ProjectLicense, "project_license in the policy file"
	}
	return o
}

// load reads the policy and scans the project.
func (c *common) load() (*scan.Result, *policy.Policy, error) {
	p, _, err := c.loadPolicy()
	if err != nil {
		return nil, nil, err
	}
	res, err := scan.Run(c.options(p))
	if err != nil {
		return nil, nil, err
	}
	return res, p, nil
}

// parseArgs parses flags that may appear before, between or after the
// positional arguments, which flag.Parse alone does not allow. A lone "--"
// ends flag parsing.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		if rest[0] == "--" {
			return append(pos, rest[1:]...), nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

// createOutput opens -o for writing, or returns stdout for "" and "-".
func createOutput(path string, stdout io.Writer) (io.Writer, func() error, error) {
	if path == "" || path == "-" {
		return stdout, func() error { return nil }, nil
	}
	f, err := os.Create(path) // #nosec G304 -- the output file the user named
	if err != nil {
		return nil, nil, err
	}
	return f, f.Close, nil
}
