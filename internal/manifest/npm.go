package manifest

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// PackageJSON is the part of a package.json file that matters here.
type PackageJSON struct {
	Name                 string
	Version              string
	License              string // as declared; several legacy entries joined with OR
	Private              bool
	Dependencies         map[string]string
	DevDependencies      map[string]string
	OptionalDependencies map[string]string
}

type rawPackageJSON struct {
	Name                 string            `json:"name"`
	Version              string            `json:"version"`
	License              json.RawMessage   `json:"license"`
	Licenses             json.RawMessage   `json:"licenses"`
	Private              bool              `json:"private"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
}

// ParsePackageJSON reads package.json. The license may be a string, an
// object {"type": "MIT"} or a legacy "licenses" array.
func ParsePackageJSON(b []byte) (*PackageJSON, error) {
	var raw rawPackageJSON
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("package.json: %w", err)
	}
	p := &PackageJSON{
		Name:                 raw.Name,
		Version:              raw.Version,
		Private:              raw.Private,
		Dependencies:         raw.Dependencies,
		DevDependencies:      raw.DevDependencies,
		OptionalDependencies: raw.OptionalDependencies,
	}
	p.License = licenseField(raw.License)
	if p.License == "" {
		p.License = licenseField(raw.Licenses)
	}
	return p, nil
}

func licenseField(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return strings.TrimSpace(s)
	}
	var obj struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(raw, &obj) == nil && obj.Type != "" {
		return strings.TrimSpace(obj.Type)
	}
	var list []json.RawMessage
	if json.Unmarshal(raw, &list) == nil {
		var parts []string
		for _, item := range list {
			if v := licenseField(item); v != "" {
				parts = append(parts, v)
			}
		}
		if len(parts) > 1 {
			return "(" + strings.Join(parts, " OR ") + ")"
		}
		return strings.Join(parts, "")
	}
	return ""
}

// SeeLicenseIn returns the file named by a "SEE LICENSE IN <file>" license
// value.
func SeeLicenseIn(license string) (string, bool) {
	const prefix = "SEE LICENSE IN "
	if len(license) > len(prefix) && strings.EqualFold(license[:len(prefix)], prefix) {
		return strings.TrimSpace(license[len(prefix):]), true
	}
	return "", false
}

// Deps returns the dependencies to follow, sorted by name: dependencies and
// optionalDependencies, plus devDependencies when dev is true.
func (p *PackageJSON) Deps(dev bool) []NPMDep {
	seen := map[string]bool{}
	var out []NPMDep
	add := func(m map[string]string, isDev bool) {
		for name, spec := range m {
			if seen[name] {
				continue
			}
			seen[name] = true
			out = append(out, NPMDep{Name: name, Spec: spec, Dev: isDev})
		}
	}
	add(p.Dependencies, false)
	add(p.OptionalDependencies, false)
	if dev {
		add(p.DevDependencies, true)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// NPMDep is one declared npm dependency.
type NPMDep struct {
	Name string
	Spec string
	Dev  bool
}

// PinnedVersion extracts a plain version from a range such as "^1.2.3" or
// "~1.2.3"; it returns the spec unchanged when it is not that simple.
func PinnedVersion(spec string) string {
	s := strings.TrimSpace(spec)
	s = strings.TrimLeft(s, "^~=v")
	if s == "" || strings.ContainsAny(s, " <>|*x") {
		return strings.TrimSpace(spec)
	}
	return s
}
