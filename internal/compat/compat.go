// Package compat decides whether a dependency's license can be combined
// with the project's license when the project is distributed. The rules
// are the widely documented ones (permissive code goes anywhere, GPL code
// makes the whole work GPL, AGPL extends that to network use, GPLv2-only
// and GPLv3 do not mix); they are a screening aid, not legal advice.
package compat

import (
	"strings"

	"github.com/melisakumral/licensemap/internal/spdx"
)

// Level is the outcome of a compatibility check.
type Level string

// Levels, from best to worst.
const (
	OK          Level = "ok"
	Conditional Level = "conditional"
	Unknown     Level = "unknown"
	Conflict    Level = "conflict"
)

// Rank orders levels: ok 0, conditional 1, unknown 2, conflict 3.
func (l Level) Rank() int {
	switch l {
	case OK:
		return 0
	case Conditional:
		return 1
	case Unknown:
		return 2
	}
	return 3
}

// Verdict is the result of checking one dependency license against the
// project license.
type Verdict struct {
	Level  Level  `json:"level"`
	Reason string `json:"reason"`
	// Chosen is the license the verdict relies on when the dependency
	// offers a choice (MIT OR GPL-3.0-only); empty otherwise.
	Chosen string `json:"chosen,omitempty"`
}

// NoProjectLicense explains how a project without a license is treated.
const NoProjectLicense = "no project license set: treated as closed source"

// Check compares a dependency license expression with the project license
// expression. With a choice (OR) the best option counts; with a
// combination (AND) the worst part counts. An empty project license is
// treated as closed-source distribution.
func Check(project, dep string) Verdict {
	de, err := spdx.Resolve(dep)
	if err != nil || dep == "unknown" {
		return Verdict{Level: Unknown, Reason: "the license could not be determined; check the package by hand"}
	}
	if strings.TrimSpace(project) == "" || project == "unknown" {
		return evalDep(de, "")
	}
	pe, err := spdx.Resolve(project)
	if err != nil {
		return evalDep(de, "")
	}
	return evalProject(pe, de)
}

// evalProject: a dual-licensed project can pick the license that works.
func evalProject(pe, de *spdx.Expr) Verdict {
	switch pe.Op {
	case "OR":
		var best Verdict
		for i, a := range pe.Args {
			if v := evalProject(a, de); i == 0 || v.Level.Rank() < best.Level.Rank() {
				best = v
			}
		}
		return best
	case "AND":
		var worst Verdict
		for i, a := range pe.Args {
			if v := evalProject(a, de); i == 0 || v.Level.Rank() > worst.Level.Rank() {
				worst = v
			}
		}
		return worst
	}
	return evalDep(de, pe.ID)
}

func evalDep(de *spdx.Expr, project string) Verdict {
	switch de.Op {
	case "OR":
		var best Verdict
		for i, a := range de.Args {
			v := evalDep(a, project)
			if i == 0 || v.Level.Rank() < best.Level.Rank() {
				best = v
				if a.Op == "" {
					best.Chosen = a.String()
				}
			}
		}
		return best
	case "AND":
		var worst Verdict
		for i, a := range de.Args {
			if v := evalDep(a, project); i == 0 || v.Level.Rank() > worst.Level.Rank() {
				worst = v
			}
		}
		return worst
	}
	v := Leaf(project, de.ID)
	if de.With != "" && v.Level == Conflict && spdx.CategoryOf(de.ID) == spdx.StrongCopyleft {
		return Verdict{Level: Conditional, Reason: de.ID + " WITH " + de.With + ": the exception allows linking without applying the GPL to your code"}
	}
	return v
}

// gplVersions lists the GPL versions a GNU license can be used under.
func gplVersions(id string) []string {
	switch id {
	case "GPL-2.0-only", "LGPL-2.0-only", "LGPL-2.1-only":
		return []string{"2"}
	case "GPL-2.0-or-later", "LGPL-2.0-or-later", "LGPL-2.1-or-later":
		return []string{"2", "3"}
	case "GPL-3.0-only", "GPL-3.0-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later", "AGPL-3.0-only", "AGPL-3.0-or-later":
		return []string{"3"}
	}
	return nil
}

func shareVersion(a, b []string) bool {
	for _, x := range a {
		for _, y := range b {
			if x == y {
				return true
			}
		}
	}
	return false
}

// Leaf compares two single license identifiers. An empty project means a
// closed-source project.
func Leaf(project, dep string) Verdict {
	dl, ok := spdx.Lookup(dep)
	if !ok {
		return Verdict{Level: Unknown, Reason: dep + " is not a license licensemap knows; review its terms"}
	}
	pcat := spdx.Permissive
	var pl spdx.License
	if project != "" {
		var known bool
		if pl, known = spdx.Lookup(project); known {
			pcat = pl.Category
		}
	}
	switch dl.Category {
	case spdx.Permissive:
		if dl.ID == "Apache-2.0" && project == "GPL-2.0-only" {
			return Verdict{Level: Conflict, Reason: "Apache-2.0's patent termination and indemnity terms are incompatible with GPL-2.0-only"}
		}
		return Verdict{Level: OK, Reason: "permissive: keep the copyright and license notice"}

	case spdx.WeakCopyleft:
		if pcat == spdx.Permissive || pcat == spdx.WeakCopyleft && pl.Family != dl.Family {
			return Verdict{Level: Conditional, Reason: weakReason(dl)}
		}
		if pcat == spdx.WeakCopyleft {
			return Verdict{Level: OK, Reason: "same license family as the project"}
		}
		// The project is GPL or AGPL.
		switch dl.Family {
		case "EPL", "CDDL":
			return Verdict{Level: Conflict, Reason: dl.ID + " is not compatible with the GNU GPL"}
		case "LGPL":
			if !shareVersion(gplVersions(dl.ID), gplVersions(project)) {
				return Verdict{Level: Conflict, Reason: dl.ID + " cannot be relicensed to " + project + ": no common GPL version"}
			}
		}
		return Verdict{Level: OK, Reason: dl.ID + " can be combined into a GPL work"}

	case spdx.StrongCopyleft:
		if pcat == spdx.Permissive || pcat == spdx.WeakCopyleft {
			return Verdict{Level: Conflict, Reason: "the GPL requires the combined work to be released under the GPL, which the project license does not do"}
		}
		if !shareVersion(gplVersions(dl.ID), gplVersions(project)) {
			return Verdict{Level: Conflict, Reason: dl.ID + " and " + project + " have no GPL version in common"}
		}
		return Verdict{Level: OK, Reason: "both are GPL with a common version"}

	case spdx.NetworkCopyleft:
		if dl.Family == "SSPL" {
			return Verdict{Level: Conflict, Reason: "SSPL-1.0 requires releasing the source of the whole service stack; no OSI license is compatible"}
		}
		if pcat == spdx.NetworkCopyleft {
			return Verdict{Level: OK, Reason: "both are AGPL"}
		}
		if pl.Family == "GPL" && shareVersion(gplVersions(project), []string{"3"}) {
			return Verdict{Level: Conditional, Reason: "GPLv3 section 13 allows combining with AGPL code, but the AGPL part keeps its network-use source obligation"}
		}
		return Verdict{Level: Conflict, Reason: "users who reach the software over a network must be offered the complete source of the combined work"}
	}
	return Verdict{Level: Unknown, Reason: "no rule for " + dep}
}

func weakReason(dl spdx.License) string {
	switch dl.Family {
	case "MPL":
		return "file-level copyleft: changes to MPL-covered files must be published under the MPL"
	case "LGPL":
		return "library copyleft: link dynamically or allow relinking, and publish changes to the library itself"
	case "EPL":
		return "module-level copyleft: changes to EPL-covered modules must be published under the EPL"
	}
	return "weak copyleft: changes to the dependency itself must stay under its license"
}
