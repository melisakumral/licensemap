package main

import (
	"fmt"
	"io"

	"github.com/melisakumral/licensemap/internal/policy"
	"github.com/melisakumral/licensemap/internal/report"
)

func init() {
	register(command{
		name:    "scan",
		usage:   "scan [flags] [dir]",
		summary: "list every dependency with its license",
		run:     runScan,
	})
}

func runScan(args []string, stdout, stderr io.Writer) error {
	var c common
	fs := newFlagSet("scan", stderr)
	c.bind(fs)
	format := fs.String("format", "table", "output format: table, json or markdown")
	view := fs.String("view", "list", "list or tree")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if err := c.positional(pos); err != nil {
		return err
	}
	f, err := report.ParseFormat(*format)
	if err != nil {
		return err
	}
	res, p, err := c.load()
	if err != nil {
		return err
	}
	rep := policy.Evaluate(p, res)
	switch *view {
	case "list":
		return report.Packages(stdout, f, res, rep.Verdicts)
	case "tree":
		marks := map[string]string{}
		for id, v := range rep.Verdicts {
			if v.Level != "ok" {
				marks[id] = string(v.Level)
			}
		}
		for _, fd := range rep.Findings {
			if fd.Rule == policy.RuleException {
				marks[fd.Package] = "excepted"
			}
		}
		return report.Tree(stdout, f, res, marks)
	}
	return fmt.Errorf("unknown -view %q (want list or tree)", *view)
}
