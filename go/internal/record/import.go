package record

import (
	"fmt"
	"strings"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
)

// OperatorV1Schema is the operator log's own format (Coeternal-LLC/operator-log), hashed with
// Python's sorted keys and compact separators rather than RFC 8785.
const OperatorV1Schema = "coeternal.operator.entry/v1"

// v1Copied are the operator log v1 fields carried into v2 unchanged.
var v1Copied = []string{"time", "time_quality", "recorded_at", "kind", "operation", "action", "agent", "system",
	"via", "amount", "outcome", "basis", "reference", "source", "source_id"}

// ImportOperatorV1 turns operator log v1 entries into operator v2 entries, appended to an
// operator's chain starting at seq start after prev (the chain's current head hash, or nil).
// Every result is an unsigned `operator report` marked imported, re-hashed with RFC 8785; a
// signed attestation by that operator covers them later. refers_to keeps pointing at the same
// entries, renumbered into the new chain. The originals are public already, so nothing private
// is withheld here.
func ImportOperatorV1(src []entry.Entry, start int, prev any) ([]entry.Entry, error) {
	newSeq := map[int]int{}
	var out []entry.Entry
	var first string
	for i, s := range src {
		if s["schema"] != OperatorV1Schema {
			return nil, fmt.Errorf("source entry %d: schema %v is not %s", i, s["schema"], OperatorV1Schema)
		}
		oseq, ok := entry.Int(s["seq"])
		if !ok {
			return nil, fmt.Errorf("source entry %d: no seq", i)
		}
		name := strings.ToLower(entry.Str(s["operator"]))
		if !nameRE.MatchString(name) {
			return nil, fmt.Errorf("source seq %d: operator %q is not a valid name", oseq, s["operator"])
		}
		if first == "" {
			first = name
		} else if name != first {
			return nil, fmt.Errorf("source seq %d: operator %q; import one operator's entries at a time", oseq, name)
		}
		seq := start + len(out)
		e := entry.Entry{}
		for _, f := range OperatorFields {
			e[f] = nil
		}
		for _, f := range v1Copied {
			e[f] = s[f]
		}
		e["schema"], e["writer"], e["operator"] = OperatorSchema, OperatorPrefix+name, name
		e["seq"], e["prev_entry_sha256"], e["type"] = float64(seq), prev, TypeOperatorReport
		e["imported"] = map[string]any{"from": "operator-log", "original_seq": float64(oseq),
			"original_sha256": s["entry_sha256"]}
		if r, ok := s["refers_to"].(map[string]any); ok {
			rs, ok := entry.Int(r["seq"])
			ns, found := newSeq[rs]
			if !ok || !found {
				return nil, fmt.Errorf("source seq %d: refers_to %v names no earlier entry", oseq, r)
			}
			e["refers_to"] = map[string]any{"writer": OperatorPrefix + name, "seq": float64(ns), "relation": r["relation"]}
		}
		if err := Seal(e); err != nil {
			return nil, err
		}
		newSeq[oseq] = seq
		prev = e["entry_sha256"]
		out = append(out, e)
	}
	return out, nil
}
