package server

import (
	"path/filepath"
	"time"

	"github.com/melisakumral/licensemap/internal/compat"
	"github.com/melisakumral/licensemap/internal/policy"
	"github.com/melisakumral/licensemap/internal/report"
	"github.com/melisakumral/licensemap/internal/scan"
	"github.com/melisakumral/licensemap/internal/spdx"
)

// Snapshot is what one scan produces for the dashboard.
type Snapshot struct {
	Result     *scan.Result
	Policy     *policy.Policy
	PolicyPath string
}

// State is everything the dashboard shows.
type State struct {
	Version     int    `json:"version"`
	Error       string `json:"error,omitempty"`
	ToolVersion string `json:"tool_version"`

	Project         string        `json:"project"`
	Dir             string        `json:"dir"`
	ProjectLicense  string        `json:"project_license"`
	ProjectCategory spdx.Category `json:"project_category"`
	LicenseSource   string        `json:"project_license_source"`
	ScannedAt       time.Time     `json:"scanned_at"`
	Warnings        []string      `json:"warnings"`

	Policy PolicyView `json:"policy"`

	Packages   []PackageView       `json:"packages"`
	Roots      []scan.Root         `json:"roots"`
	Tree       *report.TreeNode    `json:"tree"`
	Findings   []policy.Finding    `json:"findings"`
	Errors     int                 `json:"errors"`
	Warned     int                 `json:"warned"`
	Excepted   int                 `json:"excepted"`
	Categories []CategoryCount     `json:"categories"`
	Licenses   []LicenseView       `json:"licenses"`
	Ecosystems []EcosystemCount    `json:"ecosystems"`
	Depths     []int               `json:"depths"` // packages per depth, index 0 = depth 1
	Matrix     compat.Matrix       `json:"matrix"`
	Cells      map[string][]string `json:"cells"` // "projectCat|depCat" -> package IDs in the project's column
	History    []HistoryPoint      `json:"history"`
}

// PolicyView summarizes the policy in force.
type PolicyView struct {
	File              string             `json:"file"`
	Allow             []string           `json:"allow"`
	Deny              []string           `json:"deny"`
	FailOnUnknown     bool               `json:"fail_on_unknown"`
	FailOnConditional bool               `json:"fail_on_conditional"`
	Exceptions        []policy.Exception `json:"exceptions"`
}

// PackageView is a package with its verdict and worst finding.
type PackageView struct {
	*scan.Package
	Verdict  compat.Verdict `json:"verdict"`
	Severity string         `json:"severity,omitempty"`
	Path     []string       `json:"path"`
}

// CategoryCount is the number of packages in one category.
type CategoryCount struct {
	Category spdx.Category `json:"category"`
	Label    string        `json:"label"`
	Count    int           `json:"count"`
}

// LicenseView is one license in use.
type LicenseView struct {
	scan.LicenseCount
	Name string `json:"name"`
}

// EcosystemCount counts packages of one ecosystem.
type EcosystemCount struct {
	Ecosystem scan.Ecosystem `json:"ecosystem"`
	Manifest  string         `json:"manifest"`
	Count     int            `json:"count"`
	Direct    int            `json:"direct"`
	Problems  int            `json:"problems"`
}

// HistoryPoint records one scan.
type HistoryPoint struct {
	At       time.Time `json:"at"`
	Packages int       `json:"packages"`
	Errors   int       `json:"errors"`
	Warnings int       `json:"warnings"`
}

// BuildState turns a snapshot into dashboard state.
func BuildState(snap Snapshot) State {
	st := State{Matrix: compat.CategoryMatrix(), Cells: map[string][]string{}}
	pv := policy.Default()
	if snap.Policy != nil {
		pv = snap.Policy
	}
	st.Policy = PolicyView{
		File: snap.PolicyPath, Allow: nonNil(pv.Allow), Deny: nonNil(pv.Deny),
		FailOnUnknown: pv.UnknownFails(), FailOnConditional: pv.FailOnConditional,
		Exceptions: pv.Exceptions,
	}
	if st.Policy.Exceptions == nil {
		st.Policy.Exceptions = []policy.Exception{}
	}
	res := snap.Result
	if res == nil {
		res = &scan.Result{}
	}
	rep := policy.Evaluate(pv, res)
	st.Project, st.Dir = res.Project, filepath.Base(res.Dir)
	st.ProjectLicense, st.LicenseSource = rep.ProjectLicense, res.LicenseSource
	st.ProjectCategory = res.ProjectCategory
	if rep.ProjectLicense != res.ProjectLicense && rep.ProjectLicense != "" {
		if e, err := spdx.Resolve(rep.ProjectLicense); err == nil {
			st.ProjectCategory = e.Category()
		}
		st.LicenseSource = "policy file"
	}
	st.ScannedAt, st.Warnings, st.Roots = res.ScannedAt, nonNil(res.Warnings), res.Roots
	if st.Roots == nil {
		st.Roots = []scan.Root{}
	}
	st.Findings, st.Errors, st.Warned, st.Excepted = rep.Findings, rep.Errors, rep.Warnings, rep.Excepted
	if st.Findings == nil {
		st.Findings = []policy.Finding{}
	}
	worst := rep.Worst()
	projectCol := st.ProjectCategory
	if projectCol == spdx.Unknown || projectCol == "" {
		projectCol = spdx.Permissive // closed source is judged like permissive
	}
	eco := map[scan.Ecosystem]*EcosystemCount{}
	for _, r := range res.Roots {
		eco[r.Ecosystem] = &EcosystemCount{Ecosystem: r.Ecosystem, Manifest: r.Manifest}
	}
	maxDepth := 0
	for _, p := range res.Packages {
		v := PackageView{Package: p, Verdict: rep.Verdicts[p.ID], Severity: string(worst[p.ID]), Path: res.PathTo(p.ID)}
		st.Packages = append(st.Packages, v)
		key := string(projectCol) + "|" + string(p.Category)
		st.Cells[key] = append(st.Cells[key], p.ID)
		if e := eco[p.Ecosystem]; e != nil {
			e.Count++
			if p.Direct {
				e.Direct++
			}
			if v.Severity == string(policy.Error) || v.Severity == string(policy.Warning) {
				e.Problems++
			}
		}
		if p.Depth > maxDepth {
			maxDepth = p.Depth
		}
	}
	if st.Packages == nil {
		st.Packages = []PackageView{}
	}
	st.Depths = make([]int, maxDepth)
	for _, p := range res.Packages {
		if p.Depth > 0 {
			st.Depths[p.Depth-1]++
		}
	}
	counts := res.CategoryCounts()
	for _, c := range spdx.Categories() {
		st.Categories = append(st.Categories, CategoryCount{Category: c, Label: c.Label(), Count: counts[c]})
	}
	for _, lc := range res.LicenseCounts() {
		lv := LicenseView{LicenseCount: lc}
		if l, ok := spdx.Lookup(lc.License); ok {
			lv.Name = l.Name
		}
		st.Licenses = append(st.Licenses, lv)
	}
	if st.Licenses == nil {
		st.Licenses = []LicenseView{}
	}
	for _, e := range res.Ecosystems() {
		st.Ecosystems = append(st.Ecosystems, *eco[e])
	}
	if st.Ecosystems == nil {
		st.Ecosystems = []EcosystemCount{}
	}
	st.Tree = report.BuildTree(res)
	return st
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
