package verifycmd

import (
	"fmt"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/recordopcmd"
	"os/exec"
	"strings"
)

// The checkout, Lake toolchain and installed dependencies must be trusted.
func recheckCertificates(es []entry.Entry, charter string) (problems, notes []string) {
	head, err := exec.Command("git", "-C", charter, "rev-parse", "HEAD").Output()
	status, e := exec.Command("git", "-C", charter, "status", "--porcelain").Output()
	if err != nil || e != nil || len(status) > 0 {
		return []string{"expected a clean charter checkout"}, nil
	}
	for _, row := range es {
		ev, _ := row["evidence"].(entry.Entry)
		ad, _ := ev["adoption"].(entry.Entry)
		if ad == nil {
			continue
		}
		label := fmt.Sprintf("%s seq %v", entry.Str(row["writer"]), row["seq"])
		src, _ := ad["source"].(entry.Entry)
		if src["commit"] != strings.TrimSpace(string(head)) {
			problems = append(problems, label+": wrong charter revision")
			continue
		}
		if err := recordopcmd.CheckAdoption(es, row, ad, charter); err != nil {
			problems = append(problems, label+": "+err.Error())
			continue
		}
		notes = append(notes, label+": reconstructed signing statement checked")
	}
	if len(problems)+len(notes) == 0 {
		problems = append(problems, "no adoption certificates")
	}
	return problems, notes
}
