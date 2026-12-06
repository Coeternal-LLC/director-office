// Command verify checks a company log.
//
//	verify [-signatures] <entries.jsonl | log repo dir | office URL>
//
// Accepts the office's entries.jsonl, a clone of the public log repo (entries/**/*.json), or a
// running office's base URL. -signatures also checks every entry against the signing keys the
// log's own attestations name, for every algorithm. Prints each entry's status, then problems
// or "ok" with what the check does and does not establish. Exit status 1 means problems were found.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Coeternal-LLC/director-office/internal/entry"
	"github.com/Coeternal-LLC/director-office/internal/feed"
	"github.com/Coeternal-LLC/director-office/internal/leaks"
	"github.com/Coeternal-LLC/director-office/internal/observe"
)

func main() {
	sigs := flag.Bool("signatures", false, "require valid signatures by attested keys")
	quiet := flag.Bool("q", false, "print only problems or ok")
	leakCheck := flag.Bool("leaks", false, "check a public log repo for personal data (internal/leaks) instead")
	obs := flag.Bool("observations", false, "check the repo's observations (observations/mirror) against GitHub's saved keys instead")
	obsRule := flag.String("observer", "Coeternal-LLC/company-log .github/workflows/mirror.yml refs/heads/main",
		"with -observations: the repository, workflow and ref the tokens must name")
	flag.Parse()
	if flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: verify [-signatures] [-q] <entries.jsonl | log repo dir | office URL>")
		os.Exit(2)
	}
	src := flag.Arg(0)
	if *leakCheck {
		found, err := leaks.ScanRepo(src)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		for _, f := range found {
			fmt.Println(f)
		}
		if len(found) > 0 {
			os.Exit(1)
		}
		fmt.Println("ok: no email addresses, card digits, mailbox references, Claude or Drive links, or addresses that are not the company's")
		os.Exit(0)
	}
	if *obs {
		f := strings.Fields(*obsRule)
		if len(f) != 3 {
			fmt.Fprintln(os.Stderr, "-observer wants: repository workflow ref")
			os.Exit(2)
		}
		os.Exit(verifyObservations(src, observe.Rule{Repository: f[0], Workflow: f[1], Ref: f[2]}))
	}
	var log []entry.Entry
	var err error
	if strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://") {
		log, err = feed.Fetch(src, 0)
	} else {
		log, err = entry.Load(src)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if !*quiet {
		for i, st := range entry.Status(log) {
			fmt.Println(entry.Summary(log[i], st))
		}
	}
	problems := entry.VerifyChain(log, *sigs)
	if len(problems) > 0 {
		fmt.Println(strings.Join(problems, "\n"))
		os.Exit(1)
	}
	fmt.Printf("ok: %d entries\n", len(log))
	fmt.Print(scope(*sigs))
}

// scope says what a passing check establishes and what it leaves open, so "ok" is not read as
// more than it is.
func scope(sigs bool) string {
	s := "Established: the entries are complete and in order (each hash and each link to the previous entry check out)"
	if sigs {
		s += ", and every entry is signed, with both algorithms, by keys this log's own attestation entries name"
	}
	s += ".\nNot established here:\n" +
		"- that the attested keys belong to Coeternal's office. The attestations carry hardware quotes, and this check\n" +
		"  confirms each quote commits to those keys, but it does not verify the quote itself or match it to the code\n" +
		"  approved on chain. Until it does, compare the attested keys with ones from a source you trust.\n" +
		"- that anchor transactions exist on chain. Look them up from each anchor's output.explorer link.\n"
	if !sigs {
		s += "- signatures. Run with -signatures to check them.\n"
	}
	return s
}

// verifyObservations checks the mirror's signed observations: every GitHub token, against the
// keys saved in observations/github-jwks, and the chain of lines.
func verifyObservations(repo string, rule observe.Rule) int {
	keys := observe.JWKS{}
	files, _ := filepath.Glob(filepath.Join(repo, "observations", "github-jwks", "*.json"))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		if k, err := observe.ParseJWKS(b); err == nil {
			for id, key := range k {
				keys[id] = key
			}
		}
	}
	n, problems := observe.Check(repo, "mirror", keys, rule)
	if len(problems) > 0 {
		fmt.Println(strings.Join(problems, "\n"))
		return 1
	}
	fmt.Printf("ok: %d mirror observations, each signed by GitHub for %s %s, in an unbroken chain\n", n, rule.Repository, rule.Workflow)
	fmt.Print("Not established here: that the office's reachability was as reported at other times, or that GitHub ran the job when it says\n")
	return 0
}
