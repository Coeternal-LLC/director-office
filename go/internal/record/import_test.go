package record

import (
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
)

func v1(seq int, refers any) entry.Entry {
	return entry.Entry{"schema": OperatorV1Schema, "seq": float64(seq), "operator": "Rachel", "agent": nil,
		"time": at(seq), "time_quality": "minute", "recorded_at": at(10), "kind": "action", "operation": "run",
		"action": "did a thing", "system": "test", "via": "test", "amount": nil, "outcome": "success",
		"basis": "reported", "refers_to": refers, "reference": nil, "source": "conversation", "source_id": nil,
		"entry_sha256": "old", "prev_entry_sha256": nil, "signatures": []any{}}
}

func TestImportOperatorV1(t *testing.T) {
	src := []entry.Entry{v1(0, nil), v1(1, map[string]any{"seq": 0.0, "relation": "supersedes"})}
	es, err := ImportOperatorV1(src, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if p := Verify(es, false); len(p) != 0 {
		t.Fatal(p)
	}
	expect(t, Verify(es, true), "not yet covered")
	r := es[1]["refers_to"].(map[string]any)
	if r["seq"] != 0.0 || r["writer"] != "operator/rachel" || es[1]["type"] != TypeOperatorReport {
		t.Fatal(es[1])
	}
	if im := es[0]["imported"].(map[string]any); im["original_sha256"] != "old" || im["from"] != "operator-log" {
		t.Fatal(im)
	}
	// appended after an existing chain
	more, err := ImportOperatorV1(src[:1], 2, es[1]["entry_sha256"])
	if err != nil || Verify(append(es, more...), false) != nil {
		t.Fatal(err, Verify(append(es, more...), false))
	}
	if _, err := ImportOperatorV1([]entry.Entry{v1(0, map[string]any{"seq": 5.0, "relation": "corrects"})}, 0, nil); err == nil {
		t.Fatal("a refers_to to a missing entry must be refused")
	}
	other := v1(1, nil)
	other["operator"] = "Astra"
	if _, err := ImportOperatorV1([]entry.Entry{v1(0, nil), other}, 0, nil); err == nil {
		t.Fatal("two operators in one import must be refused")
	}
}
