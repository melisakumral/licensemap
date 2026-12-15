// Package report renders scan results and policy reports as aligned text
// tables, JSON or Markdown.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/melisakumral/licensemap/internal/compat"
	"github.com/melisakumral/licensemap/internal/scan"
	"github.com/melisakumral/licensemap/internal/spdx"
)

// Format is an output format.
type Format string

// Output formats.
const (
	Table    Format = "table"
	JSON     Format = "json"
	Markdown Format = "markdown"
)

// ParseFormat accepts table, json, markdown (or md).
func ParseFormat(s string) (Format, error) {
	switch strings.ToLower(s) {
	case "", "table", "text":
		return Table, nil
	case "json":
		return JSON, nil
	case "markdown", "md":
		return Markdown, nil
	}
	return "", fmt.Errorf("unknown format %q (want table, json or markdown)", s)
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// mdEscape keeps table cells intact.
func mdEscape(s string) string {
	return strings.NewReplacer("|", "\\|", "\n", " ").Replace(s)
}

// Packages writes the package list. verdicts, when not nil, adds a
// compatibility column.
func Packages(w io.Writer, f Format, res *scan.Result, verdicts map[string]compat.Verdict) error {
	switch f {
	case JSON:
		return writeJSON(w, res)
	case Markdown:
		_, _ = fmt.Fprintf(w, "# Dependency licenses: %s\n\n", res.Project)
		_, _ = fmt.Fprintf(w, "Project license: **%s** (%s)\n\n", orNone(res.ProjectLicense), res.LicenseSource)
		head := "| Ecosystem | Package | Version | License | Category | Source |"
		sep := "|---|---|---|---|---|---|"
		if verdicts != nil {
			head += " Compatibility |"
			sep += "---|"
		}
		_, _ = fmt.Fprintln(w, head)
		_, _ = fmt.Fprintln(w, sep)
		for _, p := range res.Packages {
			row := fmt.Sprintf("| %s | %s | %s | `%s` | %s | %s |", p.Ecosystem, mdEscape(p.Name), mdEscape(p.Version), mdEscape(p.License), p.Category.Label(), mdEscape(p.Source))
			if verdicts != nil {
				row += " " + string(verdicts[p.ID].Level) + " |"
			}
			_, _ = fmt.Fprintln(w, row)
		}
		_, _ = fmt.Fprintf(w, "\n%s\n", summary(res))
		return nil
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	head := "ECOSYSTEM\tPACKAGE\tVERSION\tLICENSE\tCATEGORY\tSOURCE"
	if verdicts != nil {
		head += "\tCOMPAT"
	}
	_, _ = fmt.Fprintln(tw, head)
	for _, p := range res.Packages {
		row := fmt.Sprintf("%s\t%s\t%s\t%s\t%s\t%s", p.Ecosystem, p.Name, p.Version, p.License, p.Category, p.Source)
		if verdicts != nil {
			row += "\t" + string(verdicts[p.ID].Level)
		}
		_, _ = fmt.Fprintln(tw, row)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(w, "\nProject %s, license %s. %s\n", res.Project, orNone(res.ProjectLicense), summary(res))
	for _, warn := range res.Warnings {
		_, _ = fmt.Fprintf(w, "warning: %s\n", warn)
	}
	return nil
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// summary is a one-line count by category.
func summary(res *scan.Result) string {
	counts := res.CategoryCounts()
	var parts []string
	for _, c := range spdx.Categories() {
		if n := counts[c]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, strings.ToLower(c.Label())))
		}
	}
	return fmt.Sprintf("%d packages: %s.", len(res.Packages), strings.Join(parts, ", "))
}

// Tree writes the dependency tree. Packages reached again are marked with
// "(*)" and not expanded twice. marks, when not nil, appends a tag to a
// package line (for example "[conflict]").
func Tree(w io.Writer, f Format, res *scan.Result, marks map[string]string) error {
	if f == JSON {
		return writeJSON(w, BuildTree(res))
	}
	fence := f == Markdown
	if fence {
		_, _ = fmt.Fprintf(w, "# Dependency tree: %s\n\n```\n", res.Project)
	}
	_, _ = fmt.Fprintf(w, "%s (%s)\n", res.Project, orNone(res.ProjectLicense))
	for i, root := range res.Roots {
		last := i == len(res.Roots)-1
		_, _ = fmt.Fprintf(w, "%s%s %s\n", branch(last), root.Ecosystem, root.Manifest)
		seen := map[string]bool{}
		writeChildren(w, res, root.Requires, indent(last), seen, marks)
	}
	if fence {
		_, _ = fmt.Fprintln(w, "```")
	}
	return nil
}

func branch(last bool) string {
	if last {
		return "└── "
	}
	return "├── "
}

func indent(last bool) string {
	if last {
		return "    "
	}
	return "│   "
}

func writeChildren(w io.Writer, res *scan.Result, ids []string, prefix string, seen map[string]bool, marks map[string]string) {
	for i, id := range ids {
		p := res.Package(id)
		if p == nil {
			continue
		}
		last := i == len(ids)-1
		line := fmt.Sprintf("%s%s%s %s  %s", prefix, branch(last), p.Name, p.Version, p.License)
		if m := marks[id]; m != "" {
			line += "  [" + m + "]"
		}
		if seen[id] && len(p.Requires) > 0 {
			_, _ = fmt.Fprintln(w, line+" (*)")
			continue
		}
		_, _ = fmt.Fprintln(w, line)
		seen[id] = true
		writeChildren(w, res, p.Requires, prefix+indent(last), seen, marks)
	}
}

// TreeNode is the nested JSON form of the tree.
type TreeNode struct {
	ID       string        `json:"id"`
	Name     string        `json:"name"`
	Version  string        `json:"version,omitempty"`
	License  string        `json:"license,omitempty"`
	Category spdx.Category `json:"category,omitempty"`
	Repeated bool          `json:"repeated,omitempty"`
	Children []*TreeNode   `json:"children,omitempty"`
}

// BuildTree nests the dependency graph under one node per ecosystem root,
// below a node for the project. Shared packages appear under every parent
// but are expanded only the first time; later copies are marked Repeated.
func BuildTree(res *scan.Result) *TreeNode {
	top := &TreeNode{ID: "project", Name: res.Project, License: res.ProjectLicense, Category: res.ProjectCategory}
	for _, root := range res.Roots {
		rn := &TreeNode{ID: "root/" + string(root.Ecosystem), Name: root.Name, Version: root.Manifest}
		seen := map[string]bool{}
		rn.Children = buildChildren(res, root.Requires, seen)
		top.Children = append(top.Children, rn)
	}
	return top
}

func buildChildren(res *scan.Result, ids []string, seen map[string]bool) []*TreeNode {
	var out []*TreeNode
	for _, id := range ids {
		p := res.Package(id)
		if p == nil {
			continue
		}
		n := &TreeNode{ID: p.ID, Name: p.Name, Version: p.Version, License: p.License, Category: p.Category}
		if seen[id] {
			n.Repeated = len(p.Requires) > 0
		} else {
			seen[id] = true
			n.Children = buildChildren(res, p.Requires, seen)
		}
		out = append(out, n)
	}
	return out
}
