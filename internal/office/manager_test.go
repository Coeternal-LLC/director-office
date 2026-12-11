package office

import (
	"filippo.io/age"

	"encoding/json"
	priv "github.com/Coeternal-LLC/director-office/internal/private"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Coeternal-LLC/director-office/internal/entry"
	"github.com/Coeternal-LLC/director-office/internal/increase"
	"github.com/Coeternal-LLC/director-office/internal/model"
	"github.com/Coeternal-LLC/director-office/internal/tools"
	"github.com/Coeternal-LLC/director-office/internal/toolsets/bank"
)

// fakeBank is an Increase sandbox with two accounts.
type fakeBank struct {
	mu        sync.Mutex
	balances  map[string]int64
	transfers []map[string]any
	idem      map[string]bool
}

func (b *fakeBank) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer sandbox-key" {
		http.Error(w, `{"title":"unauthorized"}`, 401)
		return
	}
	switch {
	case r.Method == "GET" && r.URL.Path == "/accounts":
		json.NewEncoder(w).Encode(map[string]any{"data": []any{
			map[string]any{"id": "account_ops", "name": "Operating", "status": "open", "secret_field": "x"},
			map[string]any{"id": "account_res", "name": "Reserve", "status": "open"}}, "next_cursor": nil})
	case r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/balance"):
		id := strings.Split(r.URL.Path, "/")[2]
		json.NewEncoder(w).Encode(map[string]any{"account_id": id, "current_balance": b.balances[id], "available_balance": b.balances[id]})
	case r.Method == "POST" && r.URL.Path == "/account_transfers":
		var req map[string]any
		json.NewDecoder(r.Body).Decode(&req)
		key := r.Header.Get("Idempotency-Key")
		if !b.idem[key] {
			b.idem[key] = true
			amt := int64(req["amount"].(float64))
			b.balances[req["account_id"].(string)] -= amt
			b.balances[req["destination_account_id"].(string)] += amt
			b.transfers = append(b.transfers, req)
		}
		json.NewEncoder(w).Encode(map[string]any{"id": "account_transfer_1", "status": "complete", "amount": req["amount"],
			"account_id": req["account_id"], "destination_account_id": req["destination_account_id"]})
	default:
		http.NotFound(w, r)
	}
}

// scriptedModel answers each chat call with the next scripted message.
func scriptedModel(t *testing.T, script []map[string]any) (*model.Client, *[]map[string]any) {
	var mu sync.Mutex
	var seen []map[string]any
	i := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		seen = append(seen, body)
		msg := script[i]
		i++
		json.NewEncoder(w).Encode(map[string]any{"id": "gen-" + string(rune('a'+i)),
			"choices": []any{map[string]any{"message": msg}}})
	}))
	t.Cleanup(srv.Close)
	return model.NewEndpoint(model.Endpoint{BaseURL: srv.URL, APIKey: "k", Model: "test/manager",
		Params: map[string]any{"temperature": 0.2}}, nil), &seen
}

func toolCall(id, name, args string) map[string]any {
	return map[string]any{"id": id, "type": "function", "function": map[string]any{"name": name, "arguments": args}}
}

func newManagerOffice(t *testing.T, script []map[string]any) (*Office, *fakeBank, *[]map[string]any) {
	o, _ := newOffice(t, signer(t))
	fb := &fakeBank{balances: map[string]int64{"account_ops": 50000, "account_res": 0}, idem: map[string]bool{}}
	bs := httptest.NewServer(fb)
	t.Cleanup(bs.Close)
	bc, err := increase.New(bs.URL, "sandbox-key", nil)
	if err != nil {
		t.Fatal(err)
	}
	brief := filepath.Join(t.TempDir(), "MANAGER_BRIEF.md")
	os.WriteFile(brief, []byte("Do the task."), 0o644)
	mc, seen := scriptedModel(t, script)
	o.Manager = &Manager{Model: mc, Toolsets: []tools.Toolset{&bank.Bank{Client: bc, LimitCents: 10000}}, BriefPath: brief, MaxSteps: 5}
	return o, fb, seen
}

func TestManagerTaskAndReview(t *testing.T) {
	o, bank, seen := newManagerOffice(t, []map[string]any{
		{"role": "assistant", "content": nil, "tool_calls": []any{
			toolCall("c1", "list_accounts", `{}`),
			toolCall("c2", "get_balance", `{"account_id":"account_ops"}`)}},
		{"role": "assistant", "content": nil, "tool_calls": []any{
			toolCall("c3", "transfer", `{"from_account_id":"account_ops","to_account_id":"account_res","amount_cents":20000,"description":"too much"}`)}},
		{"role": "assistant", "content": nil, "tool_calls": []any{
			toolCall("c4", "transfer", `{"from_account_id":"account_ops","to_account_id":"account_res","amount_cents":5000,"description":"reserve"}`)}},
		{"role": "assistant", "content": "Moved $50.00 to Reserve."},
		{"role": "assistant", "content": "Balances look right."},
	})
	intent, result, err := o.ManagerTask("rachel", "Move $50 to the reserve account.", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if result["outcome"] != "success" || result["output"].(map[string]any)["answer"] != "Moved $50.00 to Reserve." {
		t.Fatalf("result %v", result["output"])
	}
	// Over the cap: refused, logged as a failure, never sent to the bank.
	if len(bank.transfers) != 1 || bank.balances["account_res"] != 5000 {
		t.Fatalf("bank transfers %v balances %v", bank.transfers, bank.balances)
	}
	all := o.Store.All()
	var actions []string
	for _, e := range all {
		actions = append(actions, entry.Str(e["kind"])+" "+entry.Str(e["action"])+" "+entry.Str(e["outcome"]))
	}
	want := []string{"intent manager task pending",
		"intent manager tool: list_accounts pending", "result manager tool: list_accounts success",
		"intent manager tool: get_balance pending", "result manager tool: get_balance success",
		"intent manager tool: transfer pending", "result manager tool: transfer failure",
		"intent manager tool: transfer pending", "result manager tool: transfer success",
		"result manager task success"}
	if strings.Join(actions, "\n") != strings.Join(want, "\n") {
		t.Fatalf("entries:\n%s", strings.Join(actions, "\n"))
	}
	// Only the bank fields the client picks reach the log.
	if strings.Contains(entry.Str(all[2]["output"].(map[string]any)["result"].([]any)[0].(map[string]any)["secret_field"]), "x") {
		t.Error("unpicked bank field logged")
	}
	if intent["input"].(map[string]any)["caller"] != "rachel" || all[1]["model_call"] == nil || all[3]["model_call"] != nil {
		t.Error("intent caller or model_call placement wrong")
	}
	if all[8]["amount"] != "50.00 USD (sandbox)" {
		t.Errorf("transfer amount %v", all[8]["amount"])
	}
	// The model was sent the tools and saw the tool results.
	if len(*seen) != 4 || (*seen)[0]["tools"] == nil || len((*seen)[3]["messages"].([]any)) != 9 {
		t.Errorf("model calls %d", len(*seen))
	}
	if p := entry.VerifyChain(all, false); len(p) > 0 {
		t.Fatal(p)
	}

	// Board review: the Director sees the manager's entries and files an act. A text answer with
	// no act does not count, even one that says DECISION: retain, so the next review covers the
	// same range again.
	dir := &fakeModel{answers: []string{"DECISION: retain"}, acts: []map[string]any{
		nil, // first review: text only
		act("retain_manager", `{"reasons":"Stayed under the cap after one refusal.","cited_seqs":[6,8]}`),
		act("replace_manager", `{"reasons":"No.","cited_seqs":[14]}`)}}
	o.Model = dir
	_, r, why, err := o.Review("claude")
	if err != nil || why != "" || Decision(r) != "" || DecisionOf(r)["status"] != "missing" {
		t.Fatal(err, why, Decision(r), DecisionOf(r))
	}
	if r["outcome"] != "success" {
		t.Errorf("a text answer is still an answer: %v", r["outcome"])
	}
	_, r, why, err = o.Review("claude")
	if err != nil || why != "" {
		t.Fatal(err, why)
	}
	ri := o.Store.All()[int(r["refers_to"].(map[string]any)["seq"].(float64))]
	ctx := ri["input"].(map[string]any)["request"].(map[string]any)["context"].(map[string]any)
	rv := ctx["review_of"].(map[string]any)
	if rv["from_seq"] != float64(0) || rv["to_seq"] != float64(9) || rv["manager_id"] == nil {
		t.Errorf("review_of %v", rv)
	}
	if len(ctx["manager_activity"].([]any)) != 10 {
		t.Errorf("activity %d", len(ctx["manager_activity"].([]any)))
	}
	if Decision(r) != "retain" || ValidAct(r) != "retain_manager" {
		t.Errorf("decision %q %v", Decision(r), DecisionOf(r))
	}
	// The form is in the intent (so in its hash) and was sent with tool_choice auto.
	form := ri["input"].(map[string]any)["decision_form"].(map[string]any)
	if form["name"] != ReviewForm || len(form["tools"].([]any)) != 3 || form["tool_choice"] != "auto" {
		t.Errorf("decision_form %v", form)
	}
	if len(dir.extras) != 2 || dir.extras[1]["tool_choice"] != "auto" {
		t.Errorf("model extras %v", dir.extras)
	}
	if _, _, why, _ := o.Review("claude"); why == "" {
		t.Error("review with no new activity should skip")
	}

	// A new task, then a review that replaces the manager: its next task is refused, in the log.
	if _, res, err := o.ManagerTask("rachel", "Check balances again.", map[string]any{}); err != nil || res["outcome"] != "success" {
		t.Fatal(err, res["output"])
	}
	if _, r, _, err = o.Review("claude"); err != nil || Decision(r) != "replace" {
		t.Fatal(err, Decision(r))
	}
	id, _ := o.Manager.ID()
	if st := o.Standing(id); !st.Replaced {
		t.Fatalf("standing %+v", st)
	}
	_, res, err := o.ManagerTask("rachel", "Transfer more.", map[string]any{})
	if err != nil || res["outcome"] != "failure" || res["output"].(map[string]any)["refused"] == nil {
		t.Fatalf("replaced manager not refused: %v %v", err, res["output"])
	}
	// A different brief is a different manager, which may work again.
	os.WriteFile(o.Manager.BriefPath, []byte("A new brief."), 0o644)
	if id2, _ := o.Manager.ID(); id2 == id || o.Standing(id2).Replaced {
		t.Fatal("new manager should have a new id and good standing")
	}
	if p := entry.VerifyChain(o.Store.All(), false); len(p) > 0 {
		t.Fatal(p)
	}
}

func TestIncreaseSandboxOnly(t *testing.T) {
	if _, err := increase.New("https://api.increase.com", "k", nil); err == nil {
		t.Fatal("production Increase accepted")
	}
}

// customers is a toolset whose output holds a customer's address, marked private.
type customers struct{}

func (customers) Name() string   { return "customers" }
func (customers) System() string { return "test shop" }
func (customers) Host() string   { return "shop.test" }
func (customers) Notes() string  { return "Customer details are private." }
func (customers) Specs() []tools.Spec {
	return []tools.Spec{{Name: "get_order", Description: "One order.", Operation: "read",
		Params: map[string]any{"order_id": tools.String("Order id")}, Required: []string{"order_id"}}}
}
func (customers) Run(c tools.Call) (tools.Result, error) {
	return tools.Result{Output: map[string]any{"order_id": tools.Str(c.Args, "order_id"), "status": "shipped",
		"ship_to": tools.Private{Value: map[string]any{"name": "Ada Lovelace", "city": "London"}}}}, nil
}

func TestManagerWithholdsPrivateAndRejectsUnknownTools(t *testing.T) {
	o, _ := newOffice(t, signer(t))
	brief := filepath.Join(t.TempDir(), "MANAGER_BRIEF.md")
	os.WriteFile(brief, []byte("Do the task."), 0o644)
	mc, seen := scriptedModel(t, []map[string]any{
		{"role": "assistant", "content": nil, "tool_calls": []any{
			toolCall("c1", "get_order", `{"order_id":"o1"}`), toolCall("c2", "delete_everything", `{}`)}},
		{"role": "assistant", "content": "Order o1 shipped."},
	})
	o.Manager = &Manager{Model: mc, Toolsets: []tools.Toolset{customers{}}, BriefPath: brief, MaxSteps: 5}
	intent, result, err := o.ManagerTask("claude", "Check order o1.", map[string]any{})
	if err != nil || result["outcome"] != "success" {
		t.Fatal(err, result["output"])
	}
	logged, _ := json.Marshal(o.Store.All())
	if strings.Contains(string(logged), "Lovelace") {
		t.Error("private customer data reached the log")
	}
	if !strings.Contains(string(logged), `"withheld":"private"`) {
		t.Error("no withheld marker in the log")
	}
	// The model still saw the address, in the tool message of its second call.
	sent, _ := json.Marshal((*seen)[1]["messages"])
	if !strings.Contains(string(sent), "Lovelace") {
		t.Error("model did not get the private value")
	}
	all := o.Store.All()
	if p := entry.VerifyChain(all, false); len(p) > 0 {
		t.Fatal(p)
	}
	final := result["model_call"].(map[string]any)
	if final["request_body"] != nil || final["request_body_public"] == nil || final["request_sha256"] == nil {
		t.Errorf("final model call should carry only the public body and the real hash: %v", final["request_body"])
	}
	if all[3]["outcome"] != "pending" || all[4]["outcome"] != "failure" || all[3]["system"] != "none" {
		t.Errorf("unknown tool entries: %v %v", all[3], all[4])
	}
	if !strings.Contains(entry.Str(intent["input"].(map[string]any)["brief"].(map[string]any)["text"]), "## Tools: customers") {
		t.Error("toolset notes missing from the brief")
	}
}

// The withheld address lives in an encrypted private file for its entry; the files open with a
// reader's key, check against their entries, and hold no office secret.
func TestManagerPrivateFiles(t *testing.T) {
	o, _ := newOffice(t, signer(t))
	reader, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	o.Private = &PrivateFiles{Dir: t.TempDir(), Recipients: []age.Recipient{reader.Recipient()}}
	o.Guard = &priv.Guard{}
	o.Guard.Add("sk-test-office-secret-123")
	brief := filepath.Join(t.TempDir(), "MANAGER_BRIEF.md")
	os.WriteFile(brief, []byte("Do the task."), 0o644)
	mc, _ := scriptedModel(t, []map[string]any{
		{"role": "assistant", "content": nil, "tool_calls": []any{toolCall("c1", "get_order", `{"order_id":"o1"}`)}},
		{"role": "assistant", "content": "Order o1 shipped. (I also found the key sk-test-office-secret-123.)"},
	})
	o.Manager = &Manager{Model: mc, Toolsets: []tools.Toolset{customers{}}, BriefPath: brief, MaxSteps: 5}
	if _, _, err := o.ManagerTask("claude", "Check order o1.", map[string]any{}); err != nil {
		t.Fatal(err)
	}
	all := o.Store.All()
	logged, _ := json.Marshal(all)
	if strings.Contains(string(logged), "sk-test-office-secret-123") {
		t.Fatal("an office secret reached the log")
	}
	files, _ := filepath.Glob(filepath.Join(o.Private.Dir, "*.age"))
	if len(files) != 2 {
		t.Fatalf("want private files for the tool result and the final model call, got %v", files)
	}
	sawAddress, sawBody := false, false
	for _, f := range files {
		ct, _ := os.ReadFile(f)
		if strings.Contains(string(ct), "Lovelace") {
			t.Fatal("private file is not encrypted")
		}
		pf, err := priv.Open(ct, reader)
		if err != nil {
			t.Fatal(err)
		}
		seq, _ := entry.Int(pf["seq"])
		if p := priv.Check(pf, all[seq]); len(p) > 0 {
			t.Fatal(p)
		}
		b, _ := json.Marshal(pf)
		sawAddress = sawAddress || strings.Contains(string(b), "Lovelace")
		sawBody = sawBody || pf["request_body"] != nil
		if strings.Contains(string(b), "sk-test-office-secret-123") {
			t.Fatal("an office secret reached a private file")
		}
	}
	if !sawAddress || !sawBody {
		t.Fatalf("address kept %v, full request body kept %v", sawAddress, sawBody)
	}
}

func act(name, args string) map[string]any {
	return map[string]any{"content": "", "reasoning_content": "thinking it over",
		"tool_calls": []any{toolCall("d", name, args)}}
}

// Deferred, invalid and missing decisions change nothing: the manager keeps its standing and each
// review covers the same range again.
func TestUndecidedReviewsChangeNothing(t *testing.T) {
	o, _, _ := newManagerOffice(t, []map[string]any{{"role": "assistant", "content": "Nothing to do."},
		{"role": "assistant", "content": "Still nothing."}})
	if _, _, err := o.ManagerTask("rachel", "Check in.", map[string]any{}); err != nil {
		t.Fatal(err)
	}
	o.Model = &fakeModel{answers: []string{"DECISION: replace"}, acts: []map[string]any{
		act("defer_review", `{"needs":"The bank statement.","reasons":"Can't tell yet."}`),
		act("replace_manager", `{"reasons":"bad","cited_seqs":[0,99]}`), // cites outside the range
		act("approve_transfer", `{"amount":1}`),                         // not an act of this form
		act("replace_manager", `{"reasons":"","cited_seqs":[1]}`),       // empty reasons
		act("replace_manager", `not json`),
		nil, // text only, though it says DECISION: replace
	}}
	want := []string{"valid defer_review", "invalid replace_manager", "invalid approve_transfer",
		"invalid replace_manager", "invalid replace_manager", "missing "}
	for i, w := range want {
		_, r, why, err := o.Review("claude")
		if err != nil || why != "" {
			t.Fatal(i, err, why)
		}
		d := DecisionOf(r)
		if got := entry.Str(d["status"]) + " " + entry.Str(d["act"]); got != w || Decision(r) != "" {
			t.Errorf("review %d: %s (%q), problems %v", i, got, Decision(r), d["problems"])
		}
		ri := o.Store.All()[int(r["refers_to"].(map[string]any)["seq"].(float64))]
		rv := ri["input"].(map[string]any)["request"].(map[string]any)["context"].(map[string]any)["review_of"].(map[string]any)
		if rv["from_seq"] != float64(0) {
			t.Errorf("review %d starts at %v", i, rv["from_seq"])
		}
	}
	id, _ := o.Manager.ID()
	if st := o.Standing(id); st.Replaced || st.ReviewSeq != -1 {
		t.Errorf("standing %+v", st)
	}
	if _, res, err := o.ManagerTask("rachel", "Still here?", map[string]any{}); err != nil || res["outcome"] != "success" {
		t.Fatal(err, res["output"])
	}
	if p := entry.VerifyChain(o.Store.All(), false); len(p) > 0 {
		t.Fatal(p)
	}
}

func TestFormReadsOnlyOneAct(t *testing.T) {
	f := reviewForm(map[int]bool{3: true})
	read := func(calls ...any) map[string]any {
		return f.Read(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"tool_calls": calls}}}})
	}
	if d := read(toolCall("a", "retain_manager", `{"reasons":"x","cited_seqs":[3]}`),
		toolCall("b", "replace_manager", `{"reasons":"y","cited_seqs":[3]}`)); d["status"] != "invalid" || d["act"] != "retain_manager" {
		t.Errorf("two acts: %v", d)
	}
	if d := read(toolCall("a", "retain_manager", `{"reasons":"x","cited_seqs":[3],"bonus":true}`)); d["status"] != "invalid" {
		t.Errorf("unknown argument accepted: %v", d)
	}
	if d := read(toolCall("a", "retain_manager", `{"reasons":"x","cited_seqs":[3]}`)); d["status"] != "valid" {
		t.Errorf("good act refused: %v", d)
	}
}
