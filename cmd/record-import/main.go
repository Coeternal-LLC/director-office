// Command record-import copies existing history into a company record (docs/record.md).
//
//	record-import -out <record dir> [-company <company log repo or entries.jsonl>] [-operator-log <entries.jsonl>]
//	    [-sheet <Log tab.csv> -sheet-review <review.csv> -sheet-through <seq>]
//
// Company log entries are copied unchanged: they are already company entries, signed in the TEE.
// Operator log v1 entries become unsigned operator v2 reports, re-hashed with RFC 8785 and marked
// imported, at the end of that operator's chain; a signed attestation by the operator covers
// them afterwards. Rows of the Drive Sheet after the operator log's last entry come in the same
// way, after review (internal/record/sheet.go), once the operator log is in. The sources are only read. The record is checked before anything is written,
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
	sheet := flag.String("sheet", "", "the Drive Sheet's Log tab as CSV")
	review := flag.String("sheet-review", "", "review decisions CSV: Seq, Call, Action, Kind, Operation")
	from := flag.Int("sheet-from", 69, "first Sheet seq to import (the operator log ends at 68)")
	through := flag.Int("sheet-through", -1, "last Sheet seq to import")
	flag.Parse()
	if *out == "" || (*company == "" && *oplog == "" && *sheet == "") || (*sheet != "" && (*review == "" || *through < *from)) {
		fmt.Fprintln(os.Stderr, "usage: record-import -out <record dir> [-company <log>] [-operator-log <entries.jsonl>]\n"+
			"    [-sheet <log.csv> -sheet-review <review.csv> -sheet-through <seq>]")
		os.Exit(2)
	}
	if err := run(*out, *company, *oplog, sheetArgs{*sheet, *review, *from, *through}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

type sheetArgs struct {
	path, review  string
	from, through int
}

func run(out, company, oplog string, sh sheetArgs) error {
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
	if sh.path != "" {
		es, left, err := importSheet(append(append([]entry.Entry{}, have...), add...), sh)
		if err != nil {
			return err
		}
		add = append(add, es...)
		fmt.Printf("sheet: %d rows imported, %d left out %v\n", len(es), len(left), left)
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

// importSheet appends the Sheet's reviewed rows to the operator chain the operator log started.
func importSheet(have []entry.Entry, sh sheetArgs) ([]entry.Entry, []int, error) {
	f, err := os.Open(sh.path)
	if err != nil {
		return nil, nil, err
	}
	rows, err := record.ReadSheet(f)
	f.Close()
	if err != nil {
		return nil, nil, fmt.Errorf("sheet: %w", err)
	}
	g, err := os.Open(sh.review)
	if err != nil {
		return nil, nil, err
	}
	review, err := record.ReadSheetReview(g)
	g.Close()
	if err != nil {
		return nil, nil, fmt.Errorf("sheet review: %w", err)
	}
	var name string
	for _, r := range rows {
		if r.Seq >= sh.from && r.Seq <= sh.through {
			name = strings.ToLower(r.Fields["operator"])
			break
		}
	}
	w := record.OperatorPrefix + name
	ch := record.Chains(have)[w]
	known := map[int]int{}
	for _, e := range ch {
		im, _ := e["imported"].(map[string]any)
		if im["from"] == record.SheetSource {
			return nil, nil, fmt.Errorf("the record already holds Sheet imports; nothing done")
		}
		if im["from"] == "operator-log" {
			o, _ := entry.Int(im["original_seq"])
			s, _ := entry.Int(e["seq"])
			known[o] = s
		}
	}
	if len(known) == 0 {
		return nil, nil, fmt.Errorf("import the operator log first: the Sheet continues its chain")
	}
	var prev any
	if len(ch) > 0 {
		prev = ch[len(ch)-1]["entry_sha256"]
	}
	return record.ImportSheet(rows, review, sh.from, sh.through, len(ch), prev, known)
}
