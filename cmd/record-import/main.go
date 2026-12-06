// Command record-import copies existing history into a company record (docs/record.md).
//
//	record-import -out <record dir> [-company <company log repo or entries.jsonl>] [-operator-log <entries.jsonl>]
//
// Company log entries are copied unchanged: they are already company entries, signed in the TEE.
// Operator log v1 entries become unsigned operator v2 reports, re-hashed with RFC 8785 and marked
// imported, at the end of that operator's chain; a signed attestation by the operator covers
// them afterwards. The sources are only read. The record is checked before anything is written,
// and nothing is written if the result fails the check.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/Coeternal-LLC/director-office/internal/entry"
	"github.com/Coeternal-LLC/director-office/internal/record"
)

func main() {
	out := flag.String("out", "", "record directory to write into")
	company := flag.String("company", "", "company log repo or entries.jsonl")
	oplog := flag.String("operator-log", "", "operator log v1 entries.jsonl")
	flag.Parse()
	if *out == "" || (*company == "" && *oplog == "") {
		fmt.Fprintln(os.Stderr, "usage: record-import -out <record dir> [-company <log>] [-operator-log <entries.jsonl>]")
		os.Exit(2)
	}
	if err := run(*out, *company, *oplog); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(out, company, oplog string) error {
	var have []entry.Entry
	if record.IsRecord(out) {
		var err error
		if have, err = record.Load(out); err != nil {
			return err
		}
	}
	chains := record.Chains(have)
	var add []entry.Entry
	if company != "" {
		es, err := entry.Load(company)
		if err != nil {
			return fmt.Errorf("company log: %w", err)
		}
		if len(chains[record.Company]) > len(es) {
			return fmt.Errorf("the record already has %d company entries, the source only %d", len(chains[record.Company]), len(es))
		}
		add = append(add, es[len(chains[record.Company]):]...)
	}
	if oplog != "" {
		f, err := os.Open(oplog)
		if err != nil {
			return err
		}
		src, err := entry.ReadJSONL(f)
		f.Close()
		if err != nil {
			return fmt.Errorf("operator log: %w", err)
		}
		for _, e := range have {
			if im, _ := e["imported"].(map[string]any); im["from"] == "operator-log" {
				return fmt.Errorf("the record already holds operator-log imports; nothing done")
			}
		}
		if len(src) > 0 {
			w := record.OperatorPrefix + strings.ToLower(entry.Str(src[0]["operator"]))
			var prev any
			if ch := chains[w]; len(ch) > 0 {
				prev = ch[len(ch)-1]["entry_sha256"]
			}
			es, err := record.ImportOperatorV1(src, len(chains[w]), prev)
			if err != nil {
				return err
			}
			add = append(add, es...)
		}
	}
	all := append(append([]entry.Entry{}, have...), add...)
	record.SortTimeline(all)
	if p := record.Verify(all, false); len(p) > 0 {
		return fmt.Errorf("the record would fail its check; nothing written:\n%s", strings.Join(p, "\n"))
	}
	n, err := record.Write(out, add)
	if err != nil {
		return err
	}
	fmt.Printf("added %d entries; the record now has %d\n", n, len(all))
	return nil
}
