package report

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/melisakumral/licensemap/internal/policy"
)

// Check writes a policy report.
func Check(w io.Writer, f Format, rep policy.Report) error {
	switch f {
	case JSON:
		return writeJSON(w, rep)
	case Markdown:
		_, _ = fmt.Fprintf(w, "# License check\n\n%s\n\n", checkSummary(rep))
		if len(rep.Findings) == 0 {
			_, _ = fmt.Fprintln(w, "No findings.")
			return nil
		}
		_, _ = fmt.Fprintln(w, "| Severity | Rule | Package | License | Finding | Path |")
		_, _ = fmt.Fprintln(w, "|---|---|---|---|---|---|")
		for _, fd := range rep.Findings {
			_, _ = fmt.Fprintf(w, "| %s | %s | %s %s | `%s` | %s | %s |\n",
				fd.Severity, fd.Rule, mdEscape(fd.Name), mdEscape(fd.Version), mdEscape(fd.License),
				mdEscape(fd.Message), mdEscape(strings.Join(fd.Path, " > ")))
		}
		return nil
	}
	if len(rep.Findings) == 0 {
		_, _ = fmt.Fprintln(w, "No findings.")
	} else {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "SEVERITY\tRULE\tPACKAGE\tLICENSE\tFINDING")
		for _, fd := range rep.Findings {
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", fd.Severity, fd.Rule, string(fd.Ecosystem)+"/"+fd.Name+"@"+fd.Version, fd.License, fd.Message)
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}
	_, _ = fmt.Fprintf(w, "\n%s\n", checkSummary(rep))
	return nil
}

func checkSummary(rep policy.Report) string {
	project := rep.ProjectLicense
	if project == "" {
		project = "no project license (closed source assumed)"
	}
	s := fmt.Sprintf("%d packages checked against %s: %s, %s",
		rep.Checked, project, plural(rep.Errors, "error"), plural(rep.Warnings, "warning"))
	if rep.Excepted > 0 {
		s += ", " + plural(rep.Excepted, "exception")
	}
	return s + "."
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}
