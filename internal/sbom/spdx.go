// Package sbom writes a scan result as a software bill of materials in
// SPDX 2.3 JSON or CycloneDX 1.5 JSON. Output is deterministic for a given
// result and creation time.
package sbom

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/melisakumral/licensemap/internal/scan"
	"github.com/melisakumral/licensemap/internal/spdx"
)

// Options controls document metadata.
type Options struct {
	Created     time.Time // creation time; zero means the scan time
	ToolVersion string
	// Namespace is the base URI for the SPDX document namespace.
	Namespace string
}

func (o Options) created(res *scan.Result) time.Time {
	if !o.Created.IsZero() {
		return o.Created.UTC().Truncate(time.Second)
	}
	if !res.ScannedAt.IsZero() {
		return res.ScannedAt.UTC()
	}
	return time.Unix(0, 0).UTC()
}

func (o Options) tool() string {
	if o.ToolVersion == "" {
		return "dev"
	}
	return o.ToolVersion
}

// SPDX 2.3 document types (only the fields licensemap fills).
type spdxDoc struct {
	SPDXVersion       string             `json:"spdxVersion"`
	DataLicense       string             `json:"dataLicense"`
	SPDXID            string             `json:"SPDXID"`
	Name              string             `json:"name"`
	DocumentNamespace string             `json:"documentNamespace"`
	CreationInfo      spdxCreation       `json:"creationInfo"`
	DocumentDescribes []string           `json:"documentDescribes"`
	Packages          []spdxPackage      `json:"packages"`
	Relationships     []spdxRelationship `json:"relationships"`
}

type spdxCreation struct {
	Created  string   `json:"created"`
	Creators []string `json:"creators"`
}

type spdxPackage struct {
	Name             string       `json:"name"`
	SPDXID           string       `json:"SPDXID"`
	VersionInfo      string       `json:"versionInfo,omitempty"`
	DownloadLocation string       `json:"downloadLocation"`
	FilesAnalyzed    bool         `json:"filesAnalyzed"`
	LicenseConcluded string       `json:"licenseConcluded"`
	LicenseDeclared  string       `json:"licenseDeclared"`
	CopyrightText    string       `json:"copyrightText"`
	Comment          string       `json:"comment,omitempty"`
	ExternalRefs     []spdxExtRef `json:"externalRefs,omitempty"`
	PrimaryPurpose   string       `json:"primaryPackagePurpose,omitempty"`
}

type spdxExtRef struct {
	Category string `json:"referenceCategory"`
	Type     string `json:"referenceType"`
	Locator  string `json:"referenceLocator"`
}

type spdxRelationship struct {
	Element string `json:"spdxElementId"`
	Type    string `json:"relationshipType"`
	Related string `json:"relatedSpdxElement"`
}

const noAssertion = "NOASSERTION"

// spdxLicense renders a license for SPDX fields: a valid expression of
// listed identifiers, or NOASSERTION when any part is not one.
func spdxLicense(license string) string {
	if license == "" || license == scan.UnknownLicense {
		return noAssertion
	}
	e, err := spdx.Resolve(license)
	if err != nil {
		return noAssertion
	}
	for _, id := range e.IDs() {
		if _, ok := spdx.Lookup(id); !ok {
			return noAssertion
		}
	}
	return e.String()
}

// spdxID makes a valid SPDX element ID: letters, digits, "." and "-".
func spdxID(prefix, s string) string {
	var b strings.Builder
	b.WriteString(prefix)
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	return b.String()
}

// digest is a stable fingerprint of the result's package set.
func digest(res *scan.Result) string {
	h := sha256.New()
	_, _ = io.WriteString(h, res.Project+"\n"+res.ProjectLicense+"\n")
	for _, p := range res.Packages {
		_, _ = io.WriteString(h, p.ID+" "+p.License+"\n")
	}
	return hex.EncodeToString(h.Sum(nil))
}

// SPDX builds the SPDX 2.3 document.
func SPDX(res *scan.Result, o Options) any {
	ns := o.Namespace
	if ns == "" {
		ns = "https://example.com/spdxdocs"
	}
	rootID := "SPDXRef-Root"
	doc := spdxDoc{
		SPDXVersion:       "SPDX-2.3",
		DataLicense:       "CC0-1.0",
		SPDXID:            "SPDXRef-DOCUMENT",
		Name:              res.Project,
		DocumentNamespace: fmt.Sprintf("%s/%s-%s", strings.TrimRight(ns, "/"), res.Project, digest(res)[:16]),
		CreationInfo: spdxCreation{
			Created:  o.created(res).Format(time.RFC3339),
			Creators: []string{"Tool: licensemap-" + o.tool()},
		},
		DocumentDescribes: []string{rootID},
	}
	doc.Packages = append(doc.Packages, spdxPackage{
		Name:             res.Project,
		SPDXID:           rootID,
		DownloadLocation: noAssertion,
		LicenseConcluded: spdxLicense(res.ProjectLicense),
		LicenseDeclared:  spdxLicense(res.ProjectLicense),
		CopyrightText:    noAssertion,
		PrimaryPurpose:   "APPLICATION",
	})
	doc.Relationships = append(doc.Relationships, spdxRelationship{"SPDXRef-DOCUMENT", "DESCRIBES", rootID})
	ids := map[string]string{}
	for _, p := range res.Packages {
		ids[p.ID] = spdxID("SPDXRef-Package-", p.ID)
	}
	for _, p := range res.Packages {
		declared := noAssertion
		if p.Declared != "" {
			declared = spdxLicense(p.Declared)
		}
		sp := spdxPackage{
			Name:             p.Name,
			SPDXID:           ids[p.ID],
			VersionInfo:      p.Version,
			DownloadLocation: noAssertion,
			LicenseConcluded: spdxLicense(p.License),
			LicenseDeclared:  declared,
			CopyrightText:    noAssertion,
			Comment:          "license source: " + p.Source,
			PrimaryPurpose:   "LIBRARY",
			ExternalRefs:     []spdxExtRef{{"PACKAGE-MANAGER", "purl", p.PURL}},
		}
		doc.Packages = append(doc.Packages, sp)
	}
	for _, root := range res.Roots {
		for _, c := range root.Requires {
			doc.Relationships = append(doc.Relationships, spdxRelationship{rootID, "DEPENDS_ON", ids[c]})
		}
	}
	for _, p := range res.Packages {
		for _, c := range p.Requires {
			doc.Relationships = append(doc.Relationships, spdxRelationship{ids[p.ID], "DEPENDS_ON", ids[c]})
		}
	}
	return doc
}

// WriteSPDX writes the SPDX 2.3 JSON document.
func WriteSPDX(w io.Writer, res *scan.Result, o Options) error {
	return writeJSON(w, SPDX(res, o))
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}
