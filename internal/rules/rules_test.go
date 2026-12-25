package rules

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/Coeternal-LLC/director-office/internal/entry"
)

func proposal(t *testing.T, paper, check string) map[string]any {
	t.Helper()
	p, err := os.ReadFile(paper)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(check)
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	return map[string]any{"kind": Kind, "paper": string(p), "check": c}
}

func example(t *testing.T) map[string]any {
	return proposal(t, "example/paper.txt", "example/check.json")
}

func TestExampleAnswers(t *testing.T) {
	s, err := Read(example(t))
	if err != nil {
		t.Fatal(err)
	}
	good := func() (map[string]bool, map[string]int64) {
		return map[string]bool{"tool_permitted": true, "manager_replaced": false, "approved": true, "approval_used": false, "terms_match": true},
			map[string]int64{"price": 2500, "max_price": 2500}
	}
	for _, c := range []struct {
		name string
		edit func(map[string]bool, map[string]int64)
		want Answer
		why  string
	}{
		{"all in order", func(map[string]bool, map[string]int64) {}, Go, "1"},
		{"one cent over", func(_ map[string]bool, a map[string]int64) { a["price"]++ }, Stop, "5"},
		{"spent", func(f map[string]bool, _ map[string]int64) { f["approval_used"] = true }, Stop, "3"},
		{"other terms", func(f map[string]bool, _ map[string]int64) { f["terms_match"] = false }, Stop, "4"},
		{"tool not permitted", func(f map[string]bool, _ map[string]int64) { f["tool_permitted"] = false }, Stop, "8"},
		{"manager replaced", func(f map[string]bool, _ map[string]int64) { f["manager_replaced"] = true }, Stop, "9"},
		{"no limit known", func(_ map[string]bool, a map[string]int64) { delete(a, "max_price") }, Hold, "max_price"},
		{"unknown whether spent", func(f map[string]bool, _ map[string]int64) { delete(f, "approval_used") }, Hold, "approval_used"},
	} {
		f, a := good()
		c.edit(f, a)
		v, err := s.File.Check("printify_create_product", f, a)
		if err != nil || v.Answer != c.want || !strings.Contains(strings.Join(v.Because, " "), c.why) {
			t.Errorf("%s: %v %v %v, want %v because %s", c.name, v.Answer, v.Because, err, c.want, c.why)
		}
	}
	if p := s.Print(); !strings.Contains(p, "The proposal has been used.") || !strings.Contains(p, "yes: STOP (3)") {
		t.Errorf("print:\n%s", p)
	}
}

// The facts the example was made from are the ones the office knows, all of them and in the same words.
func TestExampleFactsAreTheOffices(t *testing.T) {
	raw, err := os.ReadFile("example/office.txt")
	if err != nil {
		t.Fatal(err)
	}
	facts, amounts := 0, 0
	for _, line := range strings.Split(string(raw), "\n") {
		head, says, _ := strings.Cut(line, " | ")
		w := strings.Fields(head)
		switch {
		case len(w) == 2 && w[0] == "fact":
			facts++
			if Facts[w[1]] != says {
				t.Errorf("%s: %q, the office has %q", w[1], says, Facts[w[1]])
			}
		case len(w) == 3 && w[0] == "amount":
			amounts++
			if Amounts[w[1]] != (Amount{says, w[2]}) {
				t.Errorf("%s: %q %s, the office has %v", w[1], says, w[2], Amounts[w[1]])
			}
		}
	}
	if facts != len(Facts) || amounts != len(Amounts) {
		t.Errorf("office.txt has %d facts and %d amounts, the office %d and %d", facts, amounts, len(Facts), len(Amounts))
	}
}

func TestRefusals(t *testing.T) {
	check := func(p map[string]any) map[string]any { return p["check"].(map[string]any) }
	for name, c := range map[string]struct {
		edit func(map[string]any)
		want string
	}{
		"no paper":         {func(p map[string]any) { delete(p, "paper") }, "paper"},
		"no check":         {func(p map[string]any) { delete(p, "check") }, "check"},
		"extra key":        {func(p map[string]any) { p["enforce"] = true }, "unknown key"},
		"paper changed":    {func(p map[string]any) { p["paper"] = p["paper"].(string) + " " }, "not made from this paper"},
		"another format":   {func(p map[string]any) { check(p)["format"] = "other/2" }, "check"},
		"sentence changed": {func(p map[string]any) { check(p)["sentences"].(map[string]any)["3"] = "The manager may do it." }, "the paper does not"},
		"unknown fact": {func(p map[string]any) {
			check(p)["facts"].(map[string]any)["sunny"] = "It is sunny."
		}, "cannot know"},
		"fact given another meaning": {func(p map[string]any) {
			check(p)["facts"].(map[string]any)["approved"] = "The manager has asked."
		}, "in this office it is"},
		"amount in another unit": {func(p map[string]any) {
			for _, n := range []string{"price", "max_price"} {
				check(p)["amounts"].(map[string]any)[n].(map[string]any)["unit"] = "dollars"
			}
		}, "in this office it is"},
		"no tools": {func(p map[string]any) { check(p)["tools"] = map[string]any{} }, "no tool"},
	} {
		p := example(t)
		c.edit(p)
		if _, err := Read(p); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

func TestInForce(t *testing.T) {
	var all []entry.Entry
	decide := func(prop map[string]any, answer string) int {
		n := len(all)
		all = append(all, entry.Entry{"seq": float64(n), "kind": "intent", "role": "director", "operation": "decide",
			"input": map[string]any{"request": map[string]any{"context": map[string]any{"proposal": prop}}}},
			entry.Entry{"seq": float64(n + 1), "kind": "result", "role": "director", "operation": "decide", "outcome": "success",
				"refers_to": map[string]any{"seq": float64(n), "relation": "completes"}, "output": map[string]any{"content": answer}})
		return n + 1
	}
	if s, err := InForce(all); s != nil || err != nil {
		t.Fatal("rules in an empty log")
	}
	decide(example(t), "DECISION: authorize with changes")
	if s, err := InForce(all); s != nil || err != nil {
		t.Fatal("a conditional answer set the rules")
	}
	first := decide(example(t), "DECISION: authorize")
	decide(example(t), "DECISION: decline")
	if s, err := InForce(all); err != nil || s == nil || s.Seq != first {
		t.Fatalf("%v %v", s, err)
	}
	second := decide(example(t), "DECISION: authorize")
	if s, _ := InForce(all); s == nil || s.Seq != second {
		t.Fatal("the latest set does not replace the earlier")
	}
	bad := example(t)
	bad["paper"] = "other"
	decide(bad, "DECISION: authorize")
	if s, err := InForce(all); s != nil || err == nil {
		t.Fatal("fell back to an older set")
	}
}

// A ban that leaves out an act is shown, since the compiler does not warn of it.
func TestPartlyShowsAMissedAct(t *testing.T) {
	s, err := Read(proposal(t, "testdata/missed.paper.txt", "testdata/missed.check.json"))
	if err != nil {
		t.Fatal(err)
	}
	v, err := s.File.Check("create_certificate_product", map[string]bool{"approved": true, "approval_used": true}, nil)
	if err != nil || v.Answer != Go {
		t.Fatalf("the ban now reaches certificates (%v %v); this test and its warning can go", v, err)
	}
	for _, p := range s.Partly() {
		m := p.(map[string]any)
		if m["sentence"] == "3" && strings.Join(m["not_held_to_it"].([]string), "") == "create_certificate_product" {
			return
		}
	}
	t.Fatalf("not shown: %v", s.Partly())
}
