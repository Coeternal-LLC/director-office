package office

import (
	"sort"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
)

// operationView consumes a verified prefix. It is disposable. Admission
// always consults the writer. Distinct commitments can have equal amounts.
type operationView struct {
	next     int
	head     string
	attempts map[int]attempt
	ids      map[string]bool
	broken   bool
}
type attempt struct {
	id, stage string
	until     int
	spent     bool
}

func (v *operationView) add(row entry.Entry) {
	seq, ok := entry.Int(row["seq"])
	if ok && seq == v.next-1 && row["entry_sha256"] == v.head {
		return
	}
	if !ok || seq != v.next || entry.Str(row["prev_entry_sha256"]) != v.head || entry.Str(row["entry_sha256"]) == "" {
		v.broken = true
		return
	}
	v.next++
	v.head = entry.Str(row["entry_sha256"])
	if row["system"] != "operations" {
		return
	}
	if v.attempts == nil {
		v.attempts = map[int]attempt{}
		v.ids = map[string]bool{}
	}
	get := func(k string) map[string]any { m, _ := row[k].(map[string]any); return m }
	switch row["action"] {
	case "refusal":
		return
	case "reserve":
		id := entry.Str(get("input")["id"])
		expires, ok := entry.Int(get("evidence")["expires"])
		n, valid := entry.Int(get("input")["amount"])
		if !ok || !valid || id == "" || v.ids[id] {
			v.broken = true
			return
		}
		v.ids[id] = true
		v.attempts[seq] = attempt{id, "pending", expires, n > 0}
	case "receipt", "outcome":
		target, valid := entry.Int(get("refers_to")["seq"])
		a, present := v.attempts[target]
		stage := entry.Str(get("output")["stage"])
		if !valid || !present || get("output")["id"] != a.id ||
			(row["action"] == "outcome" && (a.stage != "pending" || (stage != "adapter_report" && stage != "unknown" && stage != "withheld"))) ||
			(row["action"] == "receipt" && (stage != "independent_receipt" || a.stage == "independent_receipt" || a.stage == "withheld")) {
			v.broken = true
			return
		}
		if stage == "withheld" {
			delete(v.ids, a.id)
		}
		a.stage = stage
		v.attempts[target] = a
	default:
		v.broken = true
	}
}
func (v operationView) check(now time.Time) Check {
	c := Check{Name: "operation receipts", Passed: !v.broken, Detail: map[string]any{"inconsistent_prefix": v.broken}}
	counts := map[string]int{}
	for seq, a := range v.attempts {
		counts[a.stage]++
		if a.stage == "unknown" || a.stage == "pending" && int64(a.until) <= now.Unix() || a.spent && a.stage == "adapter_report" {
			c.Seqs = append(c.Seqs, seq)
		}
	}
	sort.Ints(c.Seqs)
	c.Passed = c.Passed && len(c.Seqs) == 0
	c.Detail["stages"] = counts
	return c
}
func operationReceipts(rows []entry.Entry, now time.Time) Check {
	var view operationView
	for _, r := range rows {
		view.add(r)
	}
	return view.check(now)
}
