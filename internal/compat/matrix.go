package compat

import "github.com/melisakumral/licensemap/internal/spdx"

// representative is the license each category is judged by in the
// category matrix.
var representative = map[spdx.Category]string{
	spdx.Permissive:      "MIT",
	spdx.WeakCopyleft:    "MPL-2.0",
	spdx.StrongCopyleft:  "GPL-3.0-or-later",
	spdx.NetworkCopyleft: "AGPL-3.0-only",
}

// Representative returns the license that stands for a category.
func Representative(c spdx.Category) string { return representative[c] }

// Cell is one square of the category matrix.
type Cell struct {
	Project spdx.Category `json:"project"`
	Dep     spdx.Category `json:"dep"`
	Verdict Verdict       `json:"verdict"`
}

// Matrix is the category compatibility matrix: one row per dependency
// category (unknown included), one column per project category.
type Matrix struct {
	Projects []spdx.Category `json:"projects"`
	Deps     []spdx.Category `json:"deps"`
	Rows     [][]Cell        `json:"rows"`
}

// CategoryMatrix builds the matrix from representative licenses.
func CategoryMatrix() Matrix {
	projects := []spdx.Category{spdx.Permissive, spdx.WeakCopyleft, spdx.StrongCopyleft, spdx.NetworkCopyleft}
	m := Matrix{Projects: projects, Deps: spdx.Categories()}
	for _, d := range m.Deps {
		row := make([]Cell, 0, len(projects))
		for _, p := range projects {
			var v Verdict
			if d == spdx.Unknown {
				v = Verdict{Level: Unknown, Reason: "nothing can be assumed about an unidentified license"}
			} else {
				v = Leaf(representative[p], representative[d])
			}
			row = append(row, Cell{Project: p, Dep: d, Verdict: v})
		}
		m.Rows = append(m.Rows, row)
	}
	return m
}

// Lookup returns the cell for a project and dependency category.
func (m Matrix) Lookup(project, dep spdx.Category) (Cell, bool) {
	for _, row := range m.Rows {
		for _, c := range row {
			if c.Project == project && c.Dep == dep {
				return c, true
			}
		}
	}
	return Cell{}, false
}
