package record

import (
	"encoding/csv"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
)

// The Drive Sheet "Director Dry Run Log" is where operator actions were written by hand after the
// operator log's last entry (seq 68). Its rows come into the record as unsigned operator reports,
// like operator log v1 entries, after a person has reviewed the ones no machine recorded.
//
// The import takes two CSV exports:
//   - the Sheet's Log tab: Seq, Time, Time quality, Recorded at, Kind, Operation, Action, Operator,
//     Agent, System, Via, Amount, Outcome, Basis, Refers to, Reference, Source, Source ID, and
//     optionally Entity and Capacity (rows from before those columns existed leave them empty)
//   - the review decisions: Seq, Call, Action, Kind, Operation. Call is "Attest", "Edit, then
//     attest" or "Leave out"; Action, Kind and Operation, when not empty, replace the row's own.
//
// Rows not in the review were recorded by a machine (GitHub, Phala, Cloudflare, the chain, the
// office) and come in as they are. A row the review leaves out is not imported at all, and
// nothing that refers to it keeps the reference. An edited row is marked `imported.edited`: its
// public text differs from the original, which stays in the Sheet.

// SheetSource names Sheet imports in `imported.from`.
const SheetSource = "operator-sheet"

// SheetVerbs maps the Sheet's verbs that are not in the log's vocabulary to the nearest one.
var SheetVerbs = map[string]string{"send": "share", "submit": "publish", "start": "create",
	"activate": "configure", "call": "read", "confirm": "read"}

// sheetRelations reads a "Refers to" cell by its first verb. Only the Sheet's explicit
// corrects, abandons, supersedes, reverts and completes say something about the earlier entry;
// "refers to", "amends" and "confirms" (amending a filing, confirming it arrived) are plain links:
// follows.
var sheetRelations = []struct {
	re  *regexp.Regexp
	rel string
}{
	{regexp.MustCompile(`(?i)^\s*corrects\b`), "corrects"},
	{regexp.MustCompile(`(?i)^\s*abandons\b`), "abandons"},
	{regexp.MustCompile(`(?i)^\s*supersedes\b`), "supersedes"},
	{regexp.MustCompile(`(?i)^\s*reverts\b`), "reverts"},
	{regexp.MustCompile(`(?i)^\s*completes\b`), "completes"},
	{regexp.MustCompile(`(?i)^\s*(refers to|amends|confirms)\b`), "follows"},
}

var firstNumber = regexp.MustCompile(`\d+`)

// mailboxRef is a pointer into an operator's own mail client ("Spark 166452"): meaningless to
// anyone else and private, so it is dropped from the public entry, which is then marked edited.
var mailboxRef = regexp.MustCompile(`\bSpark\s+\d+`)

func dropMailboxRefs(v string) (string, bool) {
	if !mailboxRef.MatchString(v) {
		return v, false
	}
	parts := strings.FieldsFunc(mailboxRef.ReplaceAllString(v, ""), func(r rune) bool { return r == ';' || r == ',' })
	var keep []string
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			keep = append(keep, p)
		}
	}
	return strings.Join(keep, "; "), true
}

// SheetRow is one row of the Log tab.
type SheetRow struct {
	Seq    int
	Fields map[string]string
}

var sheetColumns = []string{"seq", "time", "time_quality", "recorded_at", "kind", "operation", "action", "operator",
	"agent", "system", "via", "amount", "outcome", "basis", "refers_to", "reference", "source", "source_id", "entity", "capacity"}

// ReadSheet reads the Log tab's CSV export.
func ReadSheet(r io.Reader) ([]SheetRow, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	recs, err := cr.ReadAll()
	if err != nil {
		return nil, err
	}
	var out []SheetRow
	for i, rec := range recs {
		if i == 0 && len(rec) > 0 && strings.EqualFold(strings.TrimSpace(rec[0]), "seq") {
			continue
		}
		if len(rec) == 0 || strings.TrimSpace(rec[0]) == "" {
			continue
		}
		seq, err := strconv.Atoi(strings.TrimSpace(rec[0]))
		if err != nil {
			return nil, fmt.Errorf("sheet line %d: seq %q", i+1, rec[0])
		}
		f := map[string]string{}
		for j, c := range sheetColumns {
			if j < len(rec) {
				f[c] = strings.TrimSpace(rec[j])
			}
		}
		out = append(out, SheetRow{Seq: seq, Fields: f})
	}
	return out, nil
}

// SheetReview is a reviewer's decision on one row.
type SheetReview struct {
	Call                    string
	Action, Kind, Operation string
}

// ReadSheetReview reads the review decisions CSV.
func ReadSheetReview(r io.Reader) (map[int]SheetReview, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	recs, err := cr.ReadAll()
	if err != nil {
		return nil, err
	}
	out := map[int]SheetReview{}
	for i, rec := range recs {
		if i == 0 || len(rec) < 2 || strings.TrimSpace(rec[0]) == "" {
			continue
		}
		seq, err := strconv.Atoi(strings.TrimSpace(rec[0]))
		if err != nil {
			return nil, fmt.Errorf("review line %d: seq %q", i+1, rec[0])
		}
		cell := func(j int) string {
			if j < len(rec) {
				return strings.TrimSpace(rec[j])
			}
			return ""
		}
		rv := SheetReview{Call: cell(1), Action: cell(2), Kind: cell(3), Operation: cell(4)}
		switch rv.Call {
		case "Attest", "Leave out":
		case "Edit, then attest":
			if rv.Action == "" && rv.Kind == "" && rv.Operation == "" {
				return nil, fmt.Errorf("review seq %d: edited, but no edit given", seq)
			}
		default:
			return nil, fmt.Errorf("review seq %d: call %q is not Attest, Edit, then attest or Leave out", seq, rv.Call)
		}
		if _, dup := out[seq]; dup {
			return nil, fmt.Errorf("review seq %d appears twice", seq)
		}
		out[seq] = rv
	}
	return out, nil
}

// SheetProgress reads what an operator's chain already holds of the Sheet: known maps the Sheet seqs
// in it, the operator log's included (they are the same rows), to their chain seqs, so later rows
// can refer to them; last is the highest of them. A later batch starts after it.
func SheetProgress(ch []entry.Entry) (known map[int]int, last int) {
	known, last = map[int]int{}, -1
	for _, e := range ch {
		im, _ := e["imported"].(map[string]any)
		if im["from"] != SheetSource && im["from"] != "operator-log" {
			continue
		}
		o, _ := entry.Int(im["original_seq"])
		s, _ := entry.Int(e["seq"])
		known[o] = s
		if o > last {
			last = o
		}
	}
	return known, last
}

// ImportSheet turns Sheet rows with from <= seq <= through into unsigned operator reports,
// appended to the operator's chain at seq start after prev. known maps Sheet seqs already in the
// chain (the operator log's, which are the same rows) to their chain seqs, so references to them
// hold. It returns the new entries and which rows were left out.
func ImportSheet(rows []SheetRow, review map[int]SheetReview, from, through, start int, prev any,
	known map[int]int) ([]entry.Entry, []int, error) {
	newSeq := map[int]int{}
	for k, v := range known {
		newSeq[k] = v
	}
	var out []entry.Entry
	var left []int
	seen := map[int]bool{}
	reviewed := 0
	first := ""
	for _, r := range rows {
		if r.Seq < from || r.Seq > through {
			continue
		}
		if seen[r.Seq] {
			return nil, nil, fmt.Errorf("sheet seq %d appears twice", r.Seq)
		}
		seen[r.Seq] = true
		f := r.Fields
		rv, inReview := review[r.Seq]
		if inReview {
			reviewed++
			if rv.Call == "Leave out" {
				left = append(left, r.Seq)
				continue
			}
		}
		kind, op, action := f["kind"], strings.ToLower(f["operation"]), f["action"]
		edited := false
		if inReview && rv.Call == "Edit, then attest" {
			edited = true
			if rv.Action != "" {
				action = rv.Action
			}
			if rv.Kind != "" {
				kind = rv.Kind
			}
			if rv.Operation != "" {
				op = rv.Operation
			}
		}
		if v, ok := SheetVerbs[op]; ok {
			op = v
		}
		name := strings.ToLower(f["operator"])
		if !nameRE.MatchString(name) {
			return nil, nil, fmt.Errorf("sheet seq %d: operator %q is not a valid name", r.Seq, f["operator"])
		}
		if first == "" {
			first = name
		} else if name != first {
			return nil, nil, fmt.Errorf("sheet seq %d: operator %q; import one operator's rows at a time", r.Seq, name)
		}
		tq := f["time_quality"]
		if tq == "second" {
			tq = "exact"
		}
		w := OperatorPrefix + name
		seq := start + len(out)
		e := entry.Entry{}
		for _, k := range OperatorFields {
			e[k] = nil
		}
		for _, k := range []string{"time", "recorded_at", "agent", "system", "via", "amount", "outcome", "basis",
			"reference", "source", "source_id"} {
			v := f[k]
			if k == "reference" || k == "source_id" {
				var dropped bool
				if v, dropped = dropMailboxRefs(v); dropped {
					edited = true
				}
			}
			if v != "" {
				e[k] = v
			}
		}
		ents, err := ParseEntities(f["entity"])
		if err != nil {
			return nil, nil, fmt.Errorf("sheet seq %d: %w", r.Seq, err)
		}
		if ents != nil {
			e["entity"] = ents
		}
		if c := f["capacity"]; c != "" {
			e["capacity"] = c
		}
		e["schema"], e["writer"], e["operator"] = OperatorSchema, w, name
		e["seq"], e["prev_entry_sha256"], e["type"] = float64(seq), prev, TypeOperatorReport
		e["time_quality"], e["kind"], e["operation"], e["action"] = tq, kind, op, action
		e["signatures"] = []any{}
		im := map[string]any{"from": SheetSource, "original_seq": float64(r.Seq), "original_sha256": nil}
		if edited {
			im["edited"] = true
		}
		e["imported"] = im
		if ref := f["refers_to"]; ref != "" {
			rel := ""
			for _, x := range sheetRelations {
				if x.re.MatchString(ref) {
					rel = x.rel
					break
				}
			}
			if rel == "" {
				return nil, nil, fmt.Errorf("sheet seq %d: refers to %q has no relation this import knows", r.Seq, ref)
			}
			n, _ := strconv.Atoi(firstNumber.FindString(ref))
			if ns, ok := newSeq[n]; ok && n < r.Seq {
				e["refers_to"] = map[string]any{"writer": w, "seq": float64(ns), "relation": rel}
			}
		}
		for _, p := range checkOperatorFields(w, e) {
			return nil, nil, fmt.Errorf("sheet seq %d: %s", r.Seq, p)
		}
		if err := Seal(e); err != nil {
			return nil, nil, err
		}
		newSeq[r.Seq] = seq
		prev = e["entry_sha256"]
		out = append(out, e)
	}
	if reviewed != len(review) {
		for s := range review {
			if !seen[s] && s >= from && s <= through {
				return nil, nil, fmt.Errorf("review names seq %d, which the sheet does not have", s)
			}
		}
	}
	return out, left, nil
}
