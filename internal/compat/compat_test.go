package compat

import (
	"strings"
	"testing"

	"github.com/melisakumral/licensemap/internal/spdx"
)

func TestCheck(t *testing.T) {
	cases := []struct {
		project, dep string
		want         Level
	}{
		{"MIT", "BSD-3-Clause", OK},
		{"MIT", "Apache-2.0", OK},
		{"MIT", "MPL-2.0", Conditional},
		{"MIT", "LGPL-2.1-only", Conditional},
		{"MIT", "GPL-3.0-only", Conflict},
		{"MIT", "AGPL-3.0-only", Conflict},
		{"MIT", "unknown", Unknown},
		{"MIT", "LicenseRef-custom", Unknown},
		{"MIT", "MIT OR GPL-3.0-only", OK},
		{"MIT", "MIT AND GPL-3.0-only", Conflict},
		{"MIT", "OFL-1.1 OR MIT", OK},
		{"MIT", "GPL-2.0-only WITH Classpath-exception-2.0", Conditional},
		{"", "GPL-3.0-only", Conflict},
		{"", "ISC", OK},
		{"MPL-2.0", "MPL-2.0", OK},
		{"MPL-2.0", "LGPL-3.0-only", Conditional},
		{"GPL-2.0-only", "Apache-2.0", Conflict},
		{"GPL-2.0-or-later", "Apache-2.0", OK},
		{"GPL-3.0-only", "Apache-2.0", OK},
		{"GPL-3.0-only", "LGPL-2.1-or-later", OK},
		{"GPL-2.0-only", "LGPL-3.0-only", Conflict},
		{"GPL-3.0-or-later", "MPL-2.0", OK},
		{"GPL-3.0-only", "EPL-2.0", Conflict},
		{"GPL-3.0-only", "GPL-2.0-only", Conflict},
		{"GPL-3.0-only", "GPL-2.0-or-later", OK},
		{"GPL-2.0-only", "GPL-3.0-or-later", Conflict},
		{"GPL-3.0-only", "AGPL-3.0-only", Conditional},
		{"GPL-2.0-only", "AGPL-3.0-only", Conflict},
		{"AGPL-3.0-only", "GPL-3.0-or-later", OK},
		{"AGPL-3.0-or-later", "AGPL-3.0-only", OK},
		{"AGPL-3.0-only", "SSPL-1.0", Conflict},
		{"MIT OR GPL-3.0-only", "GPL-3.0-only", OK},
		{"Apache-2.0 AND MIT", "GPL-3.0-only", Conflict},
	}
	for _, c := range cases {
		v := Check(c.project, c.dep)
		if v.Level != c.want {
			t.Errorf("Check(%q, %q) = %s (%s), want %s", c.project, c.dep, v.Level, v.Reason, c.want)
		}
		if v.Reason == "" {
			t.Errorf("Check(%q, %q) has no reason", c.project, c.dep)
		}
	}
}

func TestChosen(t *testing.T) {
	v := Check("MIT", "GPL-3.0-only OR MIT")
	if v.Chosen != "MIT" {
		t.Errorf("chosen %q", v.Chosen)
	}
	if v := Check("MIT", "MIT"); v.Chosen != "" {
		t.Errorf("single license chose %q", v.Chosen)
	}
}

func TestReasonsNameTheRule(t *testing.T) {
	if v := Check("MIT", "MPL-2.0"); !strings.Contains(v.Reason, "file-level") {
		t.Errorf("MPL reason %q", v.Reason)
	}
	if v := Check("MIT", "LGPL-3.0-or-later"); !strings.Contains(v.Reason, "relinking") {
		t.Errorf("LGPL reason %q", v.Reason)
	}
	if v := Check("GPL-3.0-only", "AGPL-3.0-only"); !strings.Contains(v.Reason, "section 13") {
		t.Errorf("AGPL reason %q", v.Reason)
	}
}

func TestLevelRank(t *testing.T) {
	for i, l := range []Level{OK, Conditional, Unknown, Conflict} {
		if l.Rank() != i {
			t.Errorf("%s rank %d", l, l.Rank())
		}
	}
}

func TestCategoryMatrix(t *testing.T) {
	m := CategoryMatrix()
	if len(m.Rows) != 5 || len(m.Projects) != 4 {
		t.Fatalf("matrix %dx%d", len(m.Rows), len(m.Projects))
	}
	want := map[[2]spdx.Category]Level{
		{spdx.Permissive, spdx.Permissive}:           OK,
		{spdx.Permissive, spdx.WeakCopyleft}:         Conditional,
		{spdx.Permissive, spdx.StrongCopyleft}:       Conflict,
		{spdx.Permissive, spdx.NetworkCopyleft}:      Conflict,
		{spdx.StrongCopyleft, spdx.StrongCopyleft}:   OK,
		{spdx.StrongCopyleft, spdx.NetworkCopyleft}:  Conditional,
		{spdx.NetworkCopyleft, spdx.StrongCopyleft}:  OK,
		{spdx.NetworkCopyleft, spdx.NetworkCopyleft}: OK,
		{spdx.WeakCopyleft, spdx.StrongCopyleft}:     Conflict,
		{spdx.StrongCopyleft, spdx.Unknown}:          Unknown,
	}
	for k, lv := range want {
		c, ok := m.Lookup(k[0], k[1])
		if !ok || c.Verdict.Level != lv {
			t.Errorf("project %s dep %s = %s, want %s", k[0], k[1], c.Verdict.Level, lv)
		}
	}
	if _, ok := m.Lookup(spdx.Unknown, spdx.Permissive); ok {
		t.Error("unknown project column should not exist")
	}
	if Representative(spdx.WeakCopyleft) != "MPL-2.0" {
		t.Error("representative")
	}
}
