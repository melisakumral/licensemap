package policy

import (
	"sort"
	"strings"

	"github.com/melisakumral/licensemap/internal/compat"
	"github.com/melisakumral/licensemap/internal/scan"
	"github.com/melisakumral/licensemap/internal/spdx"
)

// Severity of a finding.
type Severity string

// Severities, worst first.
const (
	Error   Severity = "error"
	Warning Severity = "warning"
	Info    Severity = "info"
)

func (s Severity) rank() int {
	switch s {
	case Error:
		return 0
	case Warning:
		return 1
	}
	return 2
}

// Rules a finding can come from.
const (
	RuleDenied       = "denied"
	RuleNotAllowed   = "not-allowed"
	RuleIncompatible = "incompatible"
	RuleConditional  = "conditional"
	RuleUnknown      = "unknown"
	RuleException    = "exception"
)

// Finding is one policy result for one package.
type Finding struct {
	Package   string         `json:"package"` // package ID
	Name      string         `json:"name"`
	Version   string         `json:"version"`
	Ecosystem scan.Ecosystem `json:"ecosystem"`
	License   string         `json:"license"`
	Rule      string         `json:"rule"`
	Severity  Severity       `json:"severity"`
	Message   string         `json:"message"`
	Path      []string       `json:"path,omitempty"`
}

// Report is the outcome of a policy check.
type Report struct {
	ProjectLicense string                    `json:"project_license"`
	Checked        int                       `json:"checked"`
	Errors         int                       `json:"errors"`
	Warnings       int                       `json:"warnings"`
	Excepted       int                       `json:"excepted"`
	Findings       []Finding                 `json:"findings"`
	Verdicts       map[string]compat.Verdict `json:"verdicts"` // by package ID
}

// Passed reports whether the check has no errors, and also no warnings
// when strict is true.
func (r Report) Passed(strict bool) bool {
	if strict {
		return r.Errors == 0 && r.Warnings == 0
	}
	return r.Errors == 0
}

// Worst returns the most severe finding level per package ID.
func (r Report) Worst() map[string]Severity {
	m := map[string]Severity{}
	for _, f := range r.Findings {
		if cur, ok := m[f.Package]; !ok || f.Severity.rank() < cur.rank() {
			m[f.Package] = f.Severity
		}
	}
	return m
}

// Evaluate checks every package of res against the policy. Dev-only
// packages are checked like the others; leave them out of the scan to
// skip them.
func Evaluate(p *Policy, res *scan.Result) Report {
	if p == nil {
		p = Default()
	}
	project := res.ProjectLicense
	if p.ProjectLicense != "" {
		project = p.ProjectLicense
	}
	rep := Report{ProjectLicense: project, Checked: len(res.Packages), Verdicts: map[string]compat.Verdict{}}
	for _, pkg := range res.Packages {
		v := compat.Check(project, pkg.License)
		rep.Verdicts[pkg.ID] = v
		found := p.rules(pkg, v, project)
		if ex, ok := p.exception(pkg); ok && len(found) > 0 {
			found = []Finding{{Rule: RuleException, Severity: Info, Message: "accepted by policy: " + ex.Reason}}
			rep.Excepted++
		}
		for _, f := range found {
			f.Package, f.Name, f.Version, f.Ecosystem, f.License = pkg.ID, pkg.Name, pkg.Version, pkg.Ecosystem, pkg.License
			if f.Severity != Info {
				f.Path = res.PathTo(pkg.ID)
			}
			switch f.Severity {
			case Error:
				rep.Errors++
			case Warning:
				rep.Warnings++
			}
			rep.Findings = append(rep.Findings, f)
		}
	}
	sort.SliceStable(rep.Findings, func(i, j int) bool {
		a, b := rep.Findings[i], rep.Findings[j]
		if a.Severity != b.Severity {
			return a.Severity.rank() < b.Severity.rank()
		}
		return a.Package < b.Package
	})
	return rep
}

func (p *Policy) rules(pkg *scan.Package, v compat.Verdict, project string) []Finding {
	var out []Finding
	if pkg.License == scan.UnknownLicense || pkg.Category == spdx.Unknown && v.Level == compat.Unknown {
		sev := Warning
		if p.UnknownFails() {
			sev = Error
		}
		msg := "license could not be determined"
		if pkg.Source != "" {
			msg += " (" + pkg.Source + ")"
		}
		return append(out, Finding{Rule: RuleUnknown, Severity: sev, Message: msg})
	}
	e, err := spdx.Resolve(pkg.License)
	if err == nil {
		if len(p.Deny) > 0 && denied(p.Deny, e) {
			out = append(out, Finding{Rule: RuleDenied, Severity: Error, Message: pkg.License + " is denied by policy (" + strings.Join(p.Deny, ", ") + ")"})
		}
		if len(p.Allow) > 0 && !allowed(p.Allow, e) {
			out = append(out, Finding{Rule: RuleNotAllowed, Severity: Error, Message: pkg.License + " is not on the allow list"})
		}
	}
	against := project
	if against == "" {
		against = "a closed-source project"
	}
	switch v.Level {
	case compat.Conflict:
		out = append(out, Finding{Rule: RuleIncompatible, Severity: Error, Message: "incompatible with " + against + ": " + v.Reason})
	case compat.Conditional:
		sev := Warning
		if p.FailOnConditional {
			sev = Error
		}
		out = append(out, Finding{Rule: RuleConditional, Severity: sev, Message: "compatible with conditions: " + v.Reason})
	case compat.Unknown:
		sev := Warning
		if p.UnknownFails() {
			sev = Error
		}
		out = append(out, Finding{Rule: RuleUnknown, Severity: sev, Message: v.Reason})
	}
	return out
}

func (p *Policy) exception(pkg *scan.Package) (Exception, bool) {
	for _, ex := range p.Exceptions {
		name := ex.Package
		if name != pkg.Name && name != string(pkg.Ecosystem)+"/"+pkg.Name && name != pkg.ID {
			continue
		}
		if ex.License != "" && ex.License != pkg.License {
			continue
		}
		return ex, true
	}
	return Exception{}, false
}
