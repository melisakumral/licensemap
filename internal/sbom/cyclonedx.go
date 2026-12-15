package sbom

import (
	"fmt"
	"io"
	"time"

	"github.com/melisakumral/licensemap/internal/scan"
	"github.com/melisakumral/licensemap/internal/spdx"
)

// CycloneDX 1.5 document types (only the fields licensemap fills).
type cdxDoc struct {
	BOMFormat    string          `json:"bomFormat"`
	SpecVersion  string          `json:"specVersion"`
	SerialNumber string          `json:"serialNumber"`
	Version      int             `json:"version"`
	Metadata     cdxMetadata     `json:"metadata"`
	Components   []cdxComponent  `json:"components"`
	Dependencies []cdxDependency `json:"dependencies"`
}

type cdxMetadata struct {
	Timestamp string       `json:"timestamp"`
	Tools     cdxTools     `json:"tools"`
	Component cdxComponent `json:"component"`
}

type cdxTools struct {
	Components []cdxComponent `json:"components"`
}

type cdxComponent struct {
	Type       string        `json:"type"`
	BOMRef     string        `json:"bom-ref,omitempty"`
	Name       string        `json:"name"`
	Version    string        `json:"version,omitempty"`
	Scope      string        `json:"scope,omitempty"`
	PURL       string        `json:"purl,omitempty"`
	Licenses   []cdxLicense  `json:"licenses,omitempty"`
	Properties []cdxProperty `json:"properties,omitempty"`
}

// cdxLicense is either {"license": {...}} or {"expression": "..."}.
type cdxLicense struct {
	License    *cdxLicenseID `json:"license,omitempty"`
	Expression string        `json:"expression,omitempty"`
}

type cdxLicenseID struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn"`
}

// cdxLicenses renders a license: a single listed identifier as an id, a
// compound expression as an expression, anything else by name.
func cdxLicenses(license string) []cdxLicense {
	if license == "" || license == scan.UnknownLicense {
		return nil
	}
	e, err := spdx.Resolve(license)
	if err != nil {
		return []cdxLicense{{License: &cdxLicenseID{Name: license}}}
	}
	if e.Op == "" && e.With == "" {
		if l, ok := spdx.Lookup(e.ID); ok {
			return []cdxLicense{{License: &cdxLicenseID{ID: l.ID}}}
		}
		return []cdxLicense{{License: &cdxLicenseID{Name: e.ID}}}
	}
	return []cdxLicense{{Expression: e.String()}}
}

// serial derives an RFC 4122 version 4 style UUID from the result digest
// so the same result always gets the same serial number.
func serial(res *scan.Result) string {
	d := digest(res)
	b := []byte(d[:32])
	b[12] = '4'
	b[16] = "89ab"[int(b[16])%4]
	return fmt.Sprintf("urn:uuid:%s-%s-%s-%s-%s", b[0:8], b[8:12], b[12:16], b[16:20], b[20:32])
}

// CycloneDX builds the CycloneDX 1.5 document.
func CycloneDX(res *scan.Result, o Options) any {
	const rootRef = "root"
	doc := cdxDoc{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.5",
		SerialNumber: serial(res),
		Version:      1,
		Metadata: cdxMetadata{
			Timestamp: o.created(res).Format(time.RFC3339),
			Tools: cdxTools{Components: []cdxComponent{{
				Type: "application", Name: "licensemap", Version: o.tool(),
			}}},
			Component: cdxComponent{
				Type:     "application",
				BOMRef:   rootRef,
				Name:     res.Project,
				Licenses: cdxLicenses(res.ProjectLicense),
			},
		},
	}
	for _, p := range res.Packages {
		c := cdxComponent{
			Type:     "library",
			BOMRef:   p.PURL,
			Name:     p.Name,
			Version:  p.Version,
			PURL:     p.PURL,
			Licenses: cdxLicenses(p.License),
			Properties: []cdxProperty{
				{"licensemap:category", string(p.Category)},
				{"licensemap:license-source", p.Source},
			},
		}
		if p.Dev {
			c.Scope = "optional"
		}
		doc.Components = append(doc.Components, c)
	}
	refs := map[string]string{}
	for _, p := range res.Packages {
		refs[p.ID] = p.PURL
	}
	var direct []string
	for _, root := range res.Roots {
		for _, c := range root.Requires {
			direct = append(direct, refs[c])
		}
	}
	doc.Dependencies = append(doc.Dependencies, cdxDependency{Ref: rootRef, DependsOn: nonNil(direct)})
	for _, p := range res.Packages {
		var on []string
		for _, c := range p.Requires {
			on = append(on, refs[c])
		}
		doc.Dependencies = append(doc.Dependencies, cdxDependency{Ref: p.PURL, DependsOn: nonNil(on)})
	}
	return doc
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// WriteCycloneDX writes the CycloneDX 1.5 JSON document.
func WriteCycloneDX(w io.Writer, res *scan.Result, o Options) error {
	return writeJSON(w, CycloneDX(res, o))
}

// Format names an SBOM format.
type Format string

// Supported formats.
const (
	FormatSPDX      Format = "spdx"
	FormatCycloneDX Format = "cyclonedx"
)

// ParseFormat accepts spdx, spdx-json, cyclonedx, cdx.
func ParseFormat(s string) (Format, error) {
	switch s {
	case "spdx", "spdx-json", "spdx2.3":
		return FormatSPDX, nil
	case "cyclonedx", "cdx", "cyclonedx-json":
		return FormatCycloneDX, nil
	}
	return "", fmt.Errorf("unknown SBOM format %q (want spdx or cyclonedx)", s)
}

// Write writes the result in the given format.
func Write(w io.Writer, f Format, res *scan.Result, o Options) error {
	if f == FormatCycloneDX {
		return WriteCycloneDX(w, res, o)
	}
	return WriteSPDX(w, res, o)
}
