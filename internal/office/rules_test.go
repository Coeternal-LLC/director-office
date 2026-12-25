package office

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/Coeternal-LLC/director-office/internal/entry"
	"github.com/Coeternal-LLC/director-office/internal/shop"
	"github.com/Coeternal-LLC/director-office/internal/tools"
	"github.com/Coeternal-LLC/director-office/internal/toolsets/certificate"
	"github.com/Coeternal-LLC/director-office/internal/toolsets/limits"
)

func exampleRules(t *testing.T) map[string]any {
	t.Helper()
	paper, err := os.ReadFile("../rules/example/paper.txt")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../rules/example/check.json")
	if err != nil {
		t.Fatal(err)
	}
	var check map[string]any
	if err := json.Unmarshal(raw, &check); err != nil {
		t.Fatal(err)
	}
	return map[string]any{"kind": "office_rules", "paper": string(paper), "check": check}
}

func ask(t *testing.T, o *Office, key string, prop map[string]any, answer string) (entry.Entry, int) {
	t.Helper()
	o.Model.(*fakeModel).answers = []string{answer}
	in, res, err := o.Decide("test", map[string]any{"question": "Authorize?", "context": map[string]any{key: prop}})
	if err != nil {
		t.Fatal(err)
	}
	seq, _ := entry.Int(res["seq"])
	return in, seq
}

// unsignedOffice is newManagerOffice without signatures, which are slow and not what is tested here.
func unsignedOffice(t *testing.T, script []map[string]any) (*Office, *fakeBank, *[]map[string]any) {
	o, bank, seen := newManagerOffice(t, script)
	o.Signer = nil
	return o, bank, seen
}

type made struct {
	check   map[string]any // input.rules_check, nil if absent
	outcome any
	code    any
}

// calls reads back the manager's tool calls, in order.
func calls(o *Office) []made {
	all := o.Store.All()
	var out []made
	for _, e := range all {
		if e["role"] != "manager" || e["kind"] != "result" || !strings.HasPrefix(entry.Str(e["action"]), managerToolPrefix) {
			continue
		}
		s, _ := entry.Int(e["refers_to"].(map[string]any)["seq"])
		rc, _ := all[s]["input"].(map[string]any)["rules_check"].(map[string]any)
		o, _ := e["output"].(map[string]any)
		out = append(out, made{rc, e["outcome"], o["error"]})
	}
	return out
}

// The starter rules against the code they describe, through the real tools: they must give the same answer.
func TestRulesAgreeWithCode(t *testing.T) {
	cert := func(seq int, title string, price int) string {
		return fmt.Sprintf(`{"authorization_seq":%d,"title":%q,"price_cents":%d,"max_supply":3}`, seq, title, price)
	}
	limit := func(n int) string { return fmt.Sprintf(`{"name":"certificate_max_price_cents","cents":%d}`, n) }
	o, _, _ := unsignedOffice(t, nil)
	env := func(k string) string { return map[string]string{"SHOP": "testnet", "LIMITS": "on"}[k] }
	ct, _, err := certificate.New(env)
	if err != nil {
		t.Fatal(err)
	}
	lt, _, err := limits.New(env)
	if err != nil {
		t.Fatal(err)
	}
	for _, ts := range []tools.Toolset{ct, lt} {
		ts.(tools.UsesLog).UseLog(storeLog{o})
	}
	o.Manager.Toolsets = []tools.Toolset{ct, lt}
	permit(t, o, map[string]any{"create_certificate_product": map[string]any{}, "list_certificate_products": map[string]any{},
		"set_shop_limit": map[string]any{"certificate_max_price_cents": 1000.0}})
	ask(t, o, "proposal", exampleRules(t), "DECISION: authorize")
	prop := func(title string, price float64) map[string]any {
		return map[string]any{"kind": "certificate", "title": title, "description": "", "price_cents": price, "max_supply": 3.0}
	}
	_, good := ask(t, o, shop.ProposalKey, prop("Good", 500), "DECISION: authorize")
	_, dear := ask(t, o, shop.ProposalKey, prop("Dear", 501), "DECISION: authorize")
	_, declined := ask(t, o, shop.ProposalKey, prop("No", 500), "DECISION: decline")

	type step struct{ tool, args, answer, because string }
	steps := []step{
		{"create_certificate_product", cert(good, "Good", 500), "hold", "max_price"}, // no limit set yet
		{"set_shop_limit", limit(1001), "stop", "7"},
		{"set_shop_limit", limit(500), "go", "6"},
		{"create_certificate_product", cert(declined, "No", 500), "stop", "2"},
		{"create_certificate_product", cert(good, "Other", 500), "stop", "4"},
		{"create_certificate_product", cert(dear, "Dear", 501), "stop", "5"},
		{"create_certificate_product", cert(good, "Good", 500), "go", "2"},
		{"create_certificate_product", cert(good, "Good", 500), "stop", "3"}, // the same approval again
		{"delist_certificate_product", `{"product_id":"x","reason":"y"}`, "not covered", ""},
		{"list_certificate_products", `{}`, "", ""}, // reading is not asked about
	}
	script := []map[string]any{}
	for i, s := range steps {
		script = append(script, map[string]any{"role": "assistant", "content": nil,
			"tool_calls": []any{toolCall(fmt.Sprintf("c%d", i), s.tool, s.args)}})
	}
	var seen *[]map[string]any
	o.Manager.Model, seen = scriptedModel(t, append(script, map[string]any{"role": "assistant", "content": "Done."}))
	o.Manager.MaxSteps = len(steps) + 1
	if _, res, err := o.ManagerTask("rachel", "Try things.", map[string]any{}); err != nil || res["outcome"] != "success" {
		t.Fatal(err, res)
	}
	got := calls(o)
	if len(got) != len(steps) {
		t.Fatalf("%d calls", len(got))
	}
	for i, s := range steps {
		g := got[i]
		if s.answer == "" {
			if g.check != nil {
				t.Errorf("%d %s: a read was asked about", i, s.tool)
			}
			continue
		}
		if g.check["answer"] != s.answer || !strings.Contains(fmt.Sprint(g.check["because"]), s.because) {
			t.Errorf("%d %s: rules say %v, want %s because %s", i, s.tool, g.check, s.answer, s.because)
		}
		if s.answer != "not covered" && (s.answer == "go") != (g.outcome == "success") {
			t.Errorf("%d %s: rules say %s, the code %v %v", i, s.tool, s.answer, g.outcome, g.code)
		}
	}
	all := o.Store.All()
	c := rulesAgainstCode(all, all)
	if !c.Passed || c.Detail["calls_asked_about"] != 9 {
		t.Errorf("audit %v", c)
	}
	if text, _ := json.Marshal(*seen); strings.Contains(string(text), "rules_check") {
		t.Error("the manager saw what the rules said")
	}
}

// Whatever the rules say, or if they cannot be asked at all, the manager's calls go exactly as they would without.
func TestRulesStopNothing(t *testing.T) {
	script := func() []map[string]any {
		return []map[string]any{
			{"role": "assistant", "content": nil, "tool_calls": []any{
				toolCall("c1", "transfer", `{"from_account_id":"account_ops","to_account_id":"account_res","amount_cents":5000,"description":"x"}`),
				toolCall("c2", "transfer", `{"from_account_id":"account_ops","to_account_id":"account_res","amount_cents":20000,"description":"x"}`)}},
			{"role": "assistant", "content": "Done."},
		}
	}
	run := func(o *Office, bank *fakeBank) []made {
		if _, _, err := o.ManagerTask("rachel", "Move it.", map[string]any{}); err != nil {
			t.Fatal(err)
		}
		if bank.balances["account_res"] != 5000 {
			t.Fatalf("balances %v", bank.balances)
		}
		return calls(o)
	}
	o, bank, _ := unsignedOffice(t, script())
	for _, c := range run(o, bank) {
		if c.check != nil {
			t.Fatal("asked with no rules in force")
		}
	}

	// Rules that hold every transfer: they ask for a price, which nobody knows of a transfer.
	prop := exampleRules(t)
	ts := prop["check"].(map[string]any)["tools"].(map[string]any)
	ts["transfer"] = ts["printify_create_product"]
	o, bank, _ = unsignedOffice(t, script())
	ask(t, o, "proposal", prop, "DECISION: authorize")
	got := run(o, bank)
	if got[0].check["answer"] != "hold" || got[0].outcome != "success" || got[1].outcome != "failure" {
		t.Fatalf("%v", got)
	}
	all := o.Store.All()
	if c := rulesAgainstCode(all, all); c.Passed || len(c.Seqs) != 1 {
		t.Fatalf("a call that went through against the rules is not reported: %v", c)
	}

	// A toolset that breaks when asked for its facts.
	o, bank, _ = unsignedOffice(t, script())
	o.Manager.Toolsets = []tools.Toolset{faulty{bank}}
	ask(t, o, "proposal", prop, "DECISION: authorize")
	if got := run(o, bank); got[0].check["answer"] != "error" || got[0].outcome != "success" {
		t.Fatalf("%v", got)
	}
}

type faulty struct{ *fakeBank }

func (faulty) Facts(tools.Call) tools.Known { panic("no facts today") }

func TestRulesProposal(t *testing.T) {
	o, _, _ := unsignedOffice(t, nil)
	n := o.Store.Len()
	bad := exampleRules(t)
	bad["paper"] = "1 | The manager may do anything."
	_, _, err := o.Decide("test", map[string]any{"question": "?", "context": map[string]any{"proposal": bad}})
	var re *RequestError
	if !errors.As(err, &re) || o.Store.Len() != n {
		t.Fatalf("unusable rules reached the Director: %v", err)
	}
	in, _ := ask(t, o, "proposal", exampleRules(t), "DECISION: authorize")
	oc := in["input"].(map[string]any)["office_context"].(map[string]any)
	if oc["office_rules"].(map[string]any)["in_force"] != false {
		t.Fatal("in force before the decision")
	}
	r, _ := oc["proposal"].(map[string]any)["reading"].(map[string]any)
	if !strings.Contains(entry.Str(r["what_will_be_followed"]), "STOP (3)") ||
		!reflect.DeepEqual(r["tools_that_change_things_and_have_no_rule"], []any{"transfer"}) {
		t.Fatalf("reading %v", r)
	}
	if oc := o.officeContext(map[string]any{}); oc["office_rules"].(map[string]any)["in_force"] != true {
		t.Fatal("not in force after it")
	}
}
