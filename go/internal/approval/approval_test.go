package approval

import (
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
)

func TestDecision(t *testing.T) {
	for content, want := range map[string]string{
		"Reasons.\nDECISION: authorize": "authorize",
		"**DECISION: Authorize.**":      "authorize",
		"`DECISION: decline`":           "decline",
		"DECISION: Yes — subject to X":  "yes — subject to x",
		"authorize":                     "",
	} {
		if got := Decision(entry.Entry{"output": map[string]any{"content": content}}); got != want {
			t.Errorf("%q: got %q, want %q", content, got, want)
		}
	}
}

func TestMatch(t *testing.T) {
	prop := map[string]any{"n": 3.0, "ids": []any{1.0, 2.0}, "s": "a"}
	if d := Match(prop, map[string]any{"n": int64(3), "ids": []any{2.0, 1.0}, "s": " a "}, []string{"n", "ids", "s", "absent"}, "ids"); d != nil {
		t.Fatal(d)
	}
	if d := Match(prop, map[string]any{"n": 3.0, "ids": []any{2.0, 1.0}, "s": "a"}, []string{"ids"}); len(d) != 1 {
		t.Fatal("order matters for a list that is not a set:", d)
	}
	if d := Match(prop, map[string]any{"n": 3.0, "ids": []any{1.0, 2.0, 2.0}, "s": "a", "x": 1.0}, []string{"n", "ids", "s", "x"}, "ids"); len(d) != 2 {
		t.Fatal(d)
	}
}

func TestInForce(t *testing.T) {
	var log []entry.Entry
	decide := func(prop map[string]any, answer string) int {
		rs := len(log)
		log = append(log, entry.Entry{"kind": "intent", "role": "director", "operation": "decide",
			"input": map[string]any{"request": map[string]any{"context": map[string]any{"proposal": prop}}}})
		log = append(log, entry.Entry{"kind": "result", "role": "director", "operation": "decide", "outcome": "success",
			"refers_to": map[string]any{"seq": float64(rs)}, "output": map[string]any{"content": answer}})
		return rs + 1
	}
	params := func(tools map[string]any) map[string]any {
		return map[string]any{"kind": ParametersKind, "tools": tools}
	}
	if _, ok, err := InForce(log); ok || err != nil {
		t.Fatal("an empty log has no parameters")
	}
	first := decide(params(map[string]any{"a": map[string]any{"max_price_cents": 100.0}, "b": nil}), "DECISION: authorize")
	p, ok, err := InForce(log)
	if !ok || err != nil || p.Seq != first {
		t.Fatal(p, ok, err)
	}
	if lim, yes := p.Permits("a"); !yes || lim["max_price_cents"] != 100.0 {
		t.Fatal(lim, yes)
	}
	if _, yes := p.Permits("b"); !yes {
		t.Fatal("a tool listed with no limits is permitted")
	}
	if err := Refusal(p, ok, err, "c"); err == nil {
		t.Fatal("an unlisted tool is not permitted")
	}
	if c, err := Cents(map[string]any{"max_price_cents": 100.0}, "max_price_cents"); c != 100 || err != nil {
		t.Fatal(c, err)
	}
	for _, bad := range []map[string]any{{}, {"max_price_cents": -1.0}, {"max_price_cents": 1.5}, {"max_price_cents": "100"}} {
		if _, err := Cents(bad, "max_price_cents"); err == nil {
			t.Errorf("%v must not give a limit", bad)
		}
	}

	// A decline, a conditional yes, or another kind of proposal changes nothing.
	decide(params(map[string]any{}), "DECISION: decline")
	decide(params(map[string]any{}), "DECISION: yes, subject to review")
	decide(map[string]any{"kind": "printify_product", "tools": map[string]any{}}, "DECISION: authorize")
	if p, _, _ := InForce(log); p.Seq != first {
		t.Fatalf("parameters moved to seq %d", p.Seq)
	}
	// A later authorized set replaces the earlier entirely; an empty one permits nothing.
	second := decide(params(map[string]any{}), "DECISION: authorize")
	p, ok, err = InForce(log)
	if p.Seq != second || Refusal(p, ok, err, "a") == nil {
		t.Fatal(p, ok, err)
	}
	// A malformed set permits nothing rather than falling back to an older one.
	decide(map[string]any{"kind": ParametersKind}, "DECISION: authorize")
	decide(params(map[string]any{"a": 5.0}), "DECISION: authorize")
	if _, ok, err := InForce(log); ok || err == nil {
		t.Fatal("malformed parameters must permit nothing")
	}
}
