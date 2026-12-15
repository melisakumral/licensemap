// Package policy reads a license policy file and checks a scan result
// against it: denied and allowed licenses or categories, compatibility
// with the project license, unknown licenses, and per-package exceptions.
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/melisakumral/licensemap/internal/spdx"
)

// DefaultFile is the policy file name looked for in the project directory.
const DefaultFile = ".licensemap.json"

// Policy is the content of a policy file.
type Policy struct {
	// ProjectLicense overrides the license detected for the project.
	ProjectLicense string `json:"project_license,omitempty"`
	// Allow, when not empty, lists the only licenses or categories
	// dependencies may use.
	Allow []string `json:"allow,omitempty"`
	// Deny lists licenses or categories that fail the check.
	Deny []string `json:"deny,omitempty"`
	// FailOnUnknown makes an unidentified license an error (default true).
	FailOnUnknown *bool `json:"fail_on_unknown,omitempty"`
	// FailOnConditional makes conditional compatibility an error instead
	// of a warning.
	FailOnConditional bool `json:"fail_on_conditional,omitempty"`
	// Exceptions accept specific packages regardless of the rules above.
	Exceptions []Exception `json:"exceptions,omitempty"`
}

// Exception accepts one package. Package matches a name, ecosystem/name
// or the full ID (ecosystem/name@version). License, when set, must match
// the detected license too, so the exception lapses if the license changes.
type Exception struct {
	Package string `json:"package"`
	License string `json:"license,omitempty"`
	Reason  string `json:"reason"`
}

// Default returns the policy used without a policy file: no allow or deny
// lists, unknown licenses fail.
func Default() *Policy { return &Policy{} }

// UnknownFails reports whether unknown licenses are errors.
func (p *Policy) UnknownFails() bool { return p.FailOnUnknown == nil || *p.FailOnUnknown }

// Load reads and validates a policy file.
func Load(path string) (*Policy, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- the policy file the user named
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse reads and validates policy JSON. Unknown fields are rejected so a
// typo cannot silently weaken the policy.
func Parse(b []byte) (*Policy, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	p := &Policy{}
	if err := dec.Decode(p); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return p, nil
}

// Validate checks every entry and normalizes license names to SPDX
// identifiers.
func (p *Policy) Validate() error {
	var errs []error
	norm := func(list []string, field string) []string {
		out := make([]string, 0, len(list))
		for _, v := range list {
			if c, ok := spdx.ParseCategory(v); ok {
				out = append(out, string(c))
				continue
			}
			if id, ok := spdx.Normalize(v); ok {
				out = append(out, id)
				continue
			}
			if strings.HasPrefix(v, "LicenseRef-") {
				out = append(out, v)
				continue
			}
			errs = append(errs, fmt.Errorf("policy %s: %q is neither a known SPDX identifier nor a category", field, v))
		}
		return out
	}
	p.Allow = norm(p.Allow, "allow")
	p.Deny = norm(p.Deny, "deny")
	if p.ProjectLicense != "" {
		if _, err := spdx.Resolve(p.ProjectLicense); err != nil {
			errs = append(errs, fmt.Errorf("policy project_license: %w", err))
		}
	}
	for i, e := range p.Exceptions {
		if strings.TrimSpace(e.Package) == "" {
			errs = append(errs, fmt.Errorf("policy exceptions[%d]: package is required", i))
		}
		if strings.TrimSpace(e.Reason) == "" {
			errs = append(errs, fmt.Errorf("policy exceptions[%d]: a reason is required", i))
		}
	}
	return errors.Join(errs...)
}

// matches reports whether a license identifier is named by a list of
// identifiers and categories.
func matches(list []string, id string) bool {
	cat := string(spdx.CategoryOf(id))
	for _, v := range list {
		if v == id || v == cat {
			return true
		}
	}
	return false
}

// denied: an AND expression is denied when any part is; an OR expression
// only when every choice is.
func denied(list []string, e *spdx.Expr) bool {
	switch e.Op {
	case "OR":
		for _, a := range e.Args {
			if !denied(list, a) {
				return false
			}
		}
		return true
	case "AND":
		for _, a := range e.Args {
			if denied(list, a) {
				return true
			}
		}
		return false
	}
	return matches(list, e.ID)
}

// allowed: an OR expression is allowed when any choice is; an AND
// expression only when every part is.
func allowed(list []string, e *spdx.Expr) bool {
	switch e.Op {
	case "OR":
		for _, a := range e.Args {
			if allowed(list, a) {
				return true
			}
		}
		return false
	case "AND":
		for _, a := range e.Args {
			if !allowed(list, a) {
				return false
			}
		}
		return true
	}
	return matches(list, e.ID)
}
