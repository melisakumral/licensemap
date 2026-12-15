package main

import (
	"fmt"
	"io"

	"github.com/melisakumral/licensemap/internal/policy"
	"github.com/melisakumral/licensemap/internal/report"
)

// exitPolicy is the exit status when the policy check fails.
const exitPolicy = 3

func init() {
	register(command{
		name:    "check",
		usage:   "check [flags] [dir]",
		summary: "check licenses against a policy; exit 3 on violations",
		run:     runCheck,
	})
}

func runCheck(args []string, stdout, stderr io.Writer) error {
	var c common
	fs := newFlagSet("check", stderr)
	c.bind(fs)
	format := fs.String("format", "table", "output format: table, json or markdown")
	failOn := fs.String("fail-on", "error", "fail on: error, or warning to fail on warnings too")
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
	if *failOn != "error" && *failOn != "warning" {
		return fmt.Errorf("unknown -fail-on %q (want error or warning)", *failOn)
	}
	res, p, err := c.load()
	if err != nil {
		return err
	}
	rep := policy.Evaluate(p, res)
	if err := report.Check(stdout, f, rep); err != nil {
		return err
	}
	if !rep.Passed(*failOn == "warning") {
		return exitError{code: exitPolicy}
	}
	return nil
}
