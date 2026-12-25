package printify

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Coeternal-LLC/director-office/internal/entry"
	"github.com/Coeternal-LLC/director-office/internal/tools"
)

// fakeLog is a company log in memory, indexed by seq.
type fakeLog struct {
	entries []entry.Entry
	limits  map[string]any // the operating parameters' limits for each call; nil means the default below
}

func (l *fakeLog) All() []entry.Entry { return l.entries }

func (l *fakeLog) add(e entry.Entry) int {
	n := len(l.entries)
	e["seq"] = float64(n)
	l.entries = append(l.entries, e)
	return n
}

// decide appends a Director request holding prop and its answer; it returns the answer's seq.
func (l *fakeLog) decide(prop map[string]any, answer string) int {
	rs := l.add(entry.Entry{"kind": "intent", "role": "director", "operation": "decide", "action": "Director call",
		"input": map[string]any{"request": map[string]any{"question": "q", "context": map[string]any{"proposal": prop}}}})
	return l.add(entry.Entry{"kind": "result", "role": "director", "operation": "decide", "action": "Director call",
		"outcome": "success", "refers_to": map[string]any{"seq": float64(rs), "relation": "completes"},
		"output": map[string]any{"content": answer}})
}

// call runs a tool the way the manager does: intent first, then the call, then the result.
func (l *fakeLog) call(p *Printify, name string, args map[string]any) (tools.Result, error) {
	text, _ := json.Marshal(args)
	self := fmt.Sprintf("intent-%d", len(l.entries))
	is := l.add(entry.Entry{"kind": "intent", "role": "manager", "action": "manager tool: " + name, "entry_sha256": self,
		"input": map[string]any{"tool": name, "arguments_text": string(text)}})
	lim := l.limits
	if lim == nil {
		lim = map[string]any{"max_price_cents": 20000.0}
	}
	res, err := p.Run(tools.Call{Name: name, Args: args, IdempotencyKey: self, Limits: lim})
	outcome := "success"
	if err != nil {
		outcome = "failure"
	}
	l.add(entry.Entry{"kind": "result", "role": "manager", "action": "manager tool: " + name, "outcome": outcome,
		"refers_to": map[string]any{"seq": float64(is), "relation": "completes"}})
	return res, err
}

func tee() map[string]any {
	return map[string]any{"kind": "printify_product", "title": "T", "blueprint_id": 12.0, "print_provider_id": 29.0,
		"variant_ids": []any{18100.0, 18101.0}, "price_cents": 2500.0, "design": "test-print", "position": "front"}
}

// teeArgs is a product call with the terms of tee, citing seq.
func teeArgs(seq int) map[string]any {
	a := tee()
	delete(a, "kind")
	a["authorization_seq"] = float64(seq)
	a["variant_ids"] = []any{18101.0, 18100.0} // order does not matter
	return a
}

func envOf(m map[string]string) tools.Env { return func(k string) string { return m[k] } }

const ship = `{"name":"Test Person","address1":"1 Main St","city":"Lewes","state_code":"DE","country_code":"US","zip":"19958"}`

func TestSettings(t *testing.T) {
	if ts, why, err := New(envOf(nil)); ts != nil || why == "" || err != nil {
		t.Fatal("off without a token")
	}
	ts, _, _ := New(envOf(map[string]string{"PRINTIFY_API_TOKEN": "k"}))
	for _, s := range ts.Specs() {
		if strings.Contains(s.Name, "production") || strings.Contains(s.Name, "publish") {
			t.Fatalf("a paid or public step is offered: %s", s.Name)
		}
	}
}

func TestRun(t *testing.T) {
	var last map[string]any
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer k" || r.Header.Get("User-Agent") == "" {
			w.WriteHeader(401)
			return
		}
		paths = append(paths, r.Method+" "+r.URL.Path)
		b, _ := io.ReadAll(r.Body)
		last = nil
		json.Unmarshal(b, &last)
		switch {
		case r.URL.Path == "/v1/shops.json":
			w.Write([]byte(`[{"id":555,"title":"Coeternal","sales_channel":"custom_integration"}]`))
		case r.URL.Path == "/v1/catalog/blueprints.json":
			w.Write([]byte(`[{"id":12,"title":"Unisex Jersey Short Sleeve Tee","brand":"Bella+Canvas","model":"3001"},{"id":68,"title":"Mug 11oz","brand":"Generic","model":"m"}]`))
		case r.URL.Path == "/v1/uploads/images.json":
			w.Write([]byte(`{"id":"img1","file_name":"x.png"}`))
		case r.URL.Path == "/v1/shops/555/products.json":
			w.Write([]byte(`{"id":"prod1","title":"T","variants":[{"id":18100,"is_enabled":true,"price":2500,"cost":1200},{"id":1,"is_enabled":false}],"images":[{"src":"https://images.printify.com/mockup.jpg","position":"front","is_default":true}]}`))
		case r.URL.Path == "/v1/shops/555/orders.json":
			if strings.Contains(string(b), `"zip":"00000"`) {
				w.WriteHeader(400)
				w.Write([]byte(`{"message":"Validation failed","errors":{"address_to":"1 Main St, Lewes not valid"}}`))
				return
			}
			w.Write([]byte(`{"id":"ord1"}`))
		case r.URL.Path == "/v1/shops/555/orders/shipping.json":
			w.Write([]byte(`{"standard":499,"express":999}`))
		default:
			w.WriteHeader(404)
			w.Write([]byte(`{"message":"not found"}`))
		}
	}))
	defer srv.Close()
	env := map[string]string{"PRINTIFY_API_TOKEN": "k", "PRINTIFY_BASE_URL": srv.URL, "TEST_SHIP_TO": ship}
	ts, _, err := New(envOf(env))
	if err != nil {
		t.Fatal(err)
	}
	p := ts.(*Printify)
	log := &fakeLog{}
	p.UseLog(log)
	ok := log.decide(tee(), "Reasons.\nDECISION: authorize")

	res, err := p.Run(tools.Call{Name: "printify_search_catalog", Args: map[string]any{"query": "unisex tee 3001"}})
	if err != nil || !strings.Contains(func() string { b, _ := json.Marshal(res.Output); return string(b) }(), "Jersey") {
		t.Fatal(res, err)
	}
	bad := tee()
	bad["design"] = "../x"
	if _, err := log.call(p, "printify_create_product", teeArgs(log.decide(bad, "DECISION: authorize"))); err == nil {
		t.Fatal("a design outside the company's must be refused")
	}
	res, err = log.call(p, "printify_create_product", teeArgs(ok))
	if err != nil {
		t.Fatal(err)
	}
	img := last["print_areas"].([]any)[0].(map[string]any)["placeholders"].([]any)[0].(map[string]any)["images"].([]any)[0].(map[string]any)
	if img["id"] != "img1" || last["blueprint_id"] != 12.0 {
		t.Fatal(last)
	}
	ob, _ := json.Marshal(res.Output)
	if !strings.Contains(string(ob), "mockup.jpg") || !strings.Contains(string(ob), "design_sha256") || strings.Contains(string(ob), `"id":1,`) {
		t.Fatal(string(ob))
	}

	args := map[string]any{"product_id": "prod1", "variant_id": 18100.0, "ship_to": "test"}
	if _, err := p.Run(tools.Call{Name: "printify_create_order", Args: args, IdempotencyKey: "abc"}); err == nil || !strings.Contains(err.Error(), "manual order approval") {
		t.Fatal("orders must be off until manual approval is confirmed:", err)
	}
	env["PRINTIFY_MANUAL_APPROVAL"] = "on"
	ts, _, _ = New(envOf(env))
	p = ts.(*Printify)
	res, err = p.Run(tools.Call{Name: "printify_create_order", Args: args, IdempotencyKey: "abcdef0123456789abcdef0123456789"})
	if err != nil {
		t.Fatal(err)
	}
	if last["external_id"] != "coeternal-abcdef0123456789abcdef" || last["send_shipping_notification"] != false {
		t.Fatal(last)
	}
	if a := last["address_to"].(map[string]any); a["first_name"] != "Test" || a["region"] != "DE" {
		t.Fatal(a)
	}
	for _, s := range paths {
		if strings.Contains(s, "send_to_production") {
			t.Fatal("sent to production")
		}
	}
	if _, err := p.Run(tools.Call{Name: "printify_create_order", Args: map[string]any{"product_id": "prod1", "variant_id": 18100.0, "ship_to": "1 Main St"}}); err == nil {
		t.Fatal("the manager must not name an address")
	}
	p.ship.Zip = "00000"
	_, err = p.Run(tools.Call{Name: "printify_create_order", Args: args, IdempotencyKey: "x"})
	if err == nil || strings.Contains(err.Error(), "Main St") || strings.Contains(err.Error(), "Lewes") {
		t.Fatal(err)
	}
}

func TestApproval(t *testing.T) {
	created := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/uploads/images.json":
			w.Write([]byte(`{"id":"img1"}`))
		case "/v1/shops/555/products.json":
			created++
			w.Write([]byte(`{"id":"prod1","title":"T","variants":[],"images":[]}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	ts, _, _ := New(envOf(map[string]string{"PRINTIFY_API_TOKEN": "k", "PRINTIFY_BASE_URL": srv.URL, "PRINTIFY_SHOP_ID": "555"}))
	p := ts.(*Printify)
	if _, err := p.Run(tools.Call{Name: "printify_create_product", Args: teeArgs(0)}); err == nil {
		t.Fatal("no log, no product")
	}
	log := &fakeLog{}
	p.UseLog(log)
	create := func(args map[string]any) error { _, err := log.call(p, "printify_create_product", args); return err }

	refused := map[string]int{
		"a conditional yes":          log.decide(tee(), "DECISION: Yes — subject to the conditions below"),
		"a decline":                  log.decide(tee(), "DECISION: decline"),
		"no decision line":           log.decide(tee(), "authorize"),
		"a proposal of another kind": log.decide(map[string]any{"kind": "certificate", "title": "T"}, "DECISION: authorize"),
		"a manager tool result":      log.add(entry.Entry{"kind": "result", "role": "manager", "operation": "decide", "outcome": "success"}),
		"a seq past the log":         999,
	}
	failed := log.decide(tee(), "DECISION: authorize")
	log.entries[failed]["outcome"] = "failure"
	refused["a failed Director call"] = failed
	over := tee()
	over["price_cents"] = 20001.0
	refused["a price over the cap"] = log.decide(over, "DECISION: authorize")
	for why, seq := range refused {
		if err := create(teeArgs(seq)); err == nil {
			t.Errorf("%s must not approve", why)
		}
	}

	ok := log.decide(tee(), "**DECISION: Authorize.**")
	// The price limit comes from the operating parameters: none set, or one below the approved
	// price, refuses the call.
	for _, lim := range []map[string]any{{}, {"max_price_cents": 2499.0}, {"max_price_cents": "2500"}} {
		log.limits = lim
		if err := create(teeArgs(ok)); err == nil {
			t.Errorf("limits %v must refuse a $25 product", lim)
		}
	}
	log.limits = nil
	for k, v := range map[string]any{"title": "T2", "price_cents": 2400.0, "variant_ids": []any{18100.0},
		"blueprint_id": 13.0, "design": "other", "position": "back", "description": "new"} {
		a := teeArgs(ok)
		a[k] = v
		if err := create(a); err == nil || !strings.Contains(err.Error(), "does not match") {
			t.Errorf("a different %s must be refused: %v", k, err)
		}
	}
	if created != 0 {
		t.Fatalf("%d products made by refused calls", created)
	}
	r, err := log.call(p, "printify_read_authorization", map[string]any{"authorization_seq": float64(ok)})
	if err != nil || !strings.Contains(fmt.Sprint(r.Output), "unused") {
		t.Fatal(r, err)
	}
	if err := create(teeArgs(ok)); err != nil || created != 1 {
		t.Fatal(err, created)
	}
	if err := create(teeArgs(ok)); err == nil || !strings.Contains(err.Error(), "already used") || created != 1 {
		t.Fatal("one approval, one product:", err)
	}
	r, _ = log.call(p, "printify_read_authorization", map[string]any{"authorization_seq": float64(ok)})
	if !strings.Contains(fmt.Sprint(r.Output), "already used") {
		t.Fatal(r.Output)
	}

	// A call that cited an approval and has no result (the office stopped mid-call) uses it up.
	again := log.decide(tee(), "DECISION: authorize")
	text, _ := json.Marshal(teeArgs(again))
	log.add(entry.Entry{"kind": "intent", "action": "manager tool: printify_create_product", "entry_sha256": "lost",
		"input": map[string]any{"arguments_text": string(text)}})
	if err := create(teeArgs(again)); err == nil || !strings.Contains(err.Error(), "no result") {
		t.Fatal(err)
	}
}

// What the office tells its rules about a product call, before the call runs.
func TestFacts(t *testing.T) {
	l := &fakeLog{}
	p := &Printify{log: l}
	lim := map[string]any{"max_price_cents": 3000.0}
	ok, no := l.decide(tee(), "DECISION: authorize"), l.decide(tee(), "DECISION: decline")
	ask := func(args map[string]any) string {
		k := p.Facts(tools.Call{Name: "printify_create_product", Args: args, Limits: lim})
		return fmt.Sprint(k.Facts, k.Amounts)
	}
	amounts := "map[max_price:3000 price:2500]"
	if got := ask(teeArgs(ok)); got != "map[approval_used:false approved:true terms_match:true] "+amounts {
		t.Error(got)
	}
	if got := ask(teeArgs(no)); got != "map[approved:false] "+amounts {
		t.Error(got)
	}
	other := teeArgs(ok)
	other["title"] = "Other"
	if got := ask(other); !strings.Contains(got, "terms_match:false") {
		t.Error(got)
	}
	text, _ := json.Marshal(teeArgs(ok))
	l.add(entry.Entry{"kind": "intent", "role": "manager", "action": "manager tool: printify_create_product",
		"input": map[string]any{"arguments_text": string(text)}})
	if got := ask(teeArgs(ok)); !strings.Contains(got, "approval_used:true") { // unfinished, so it may have acted
		t.Error(got)
	}
	if k := p.Facts(tools.Call{Name: "printify_get_product"}); len(k.Facts)+len(k.Amounts) != 0 {
		t.Error("facts about a tool it knows nothing of")
	}
}
