package verifycmd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
)

// recheckCertificates rechecks the Lean signing certificate in each adoption entry: the stored
// hash must match the stored source, and the Lean kernel must accept it in a charter checkout at
// the commit the entry names. Entries for another commit are reported, not rechecked.
func recheckCertificates(es []entry.Entry, charter string) (problems, notes []string) {
	head, err := exec.Command("git", "-C", charter, "rev-parse", "HEAD").Output()
	if err != nil {
		return []string{fmt.Sprintf("-certificates: %s is not a git checkout", charter)}, nil
	}
	at := strings.TrimSpace(string(head))
	for _, e := range es {
		ev, _ := e["evidence"].(map[string]any)
		ad, _ := ev["adoption"].(map[string]any)
		cert, _ := ad["certificate"].(map[string]any)
		if cert == nil {
			continue
		}
		label := fmt.Sprintf("%s seq %v", entry.Str(e["writer"]), e["seq"])
		src := entry.Str(cert["lean"])
		sum := sha256.Sum256([]byte(src))
		if hex.EncodeToString(sum[:]) != entry.Str(cert["sha256"]) {
			problems = append(problems, label+": certificate does not match its hash")
			continue
		}
		source, _ := ad["source"].(map[string]any)
		commit := entry.Str(source["commit"])
		if commit != at {
			notes = append(notes, fmt.Sprintf("%s: certificate not rechecked; it is for commit %s, the checkout is at %s", label, commit, at))
			continue
		}
		dir, err := os.MkdirTemp("", "certificate")
		if err != nil {
			problems = append(problems, label+": "+err.Error())
			continue
		}
		file := filepath.Join(dir, "Certificate.lean")
		os.WriteFile(file, []byte(src), 0o644)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		cmd := exec.CommandContext(ctx, "lake", "env", "lean", file)
		cmd.Dir = charter
		out, err := cmd.CombinedOutput()
		cancel()
		os.RemoveAll(dir)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: the Lean kernel rejects the certificate: %s", label, strings.TrimSpace(string(out))))
			continue
		}
		notes = append(notes, label+": certificate rechecked by the Lean kernel")
	}
	return problems, notes
}
