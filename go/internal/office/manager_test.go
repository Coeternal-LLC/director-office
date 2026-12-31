package office

import (
	"filippo.io/age"
	"fmt"

	"encoding/json"
	priv "github.com/Coeternal-LLC/director-office/go/internal/private"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/approval"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/model"
	"github.com/Coeternal-LLC/director-office/go/internal/tools"
)

// fakeBank is a test toolset: a ledger with two accounts, transfers between them capped at
// $100.00 and made once per idempotency key.
type fakeBank struct {
	mu        sync.Mutex
	balances  map[string]int64
	transfers []map[string]any
	idem      map[string]bool
}

func (b *fakeBank) Name() string   { return "bank" }
func (b *fakeBank) System() string { return "test ledger" }
func (b *fakeBank) Host() string   { return "ledger.test" }
func (b *fakeBank) Notes() string  { return "Transfers are capped at $100.00." }
func (b *fakeBank) Specs() []tools.Spec {
	return []tools.Spec{
		{Name: "list_accounts", Description: "The accounts.", Operation: "read"},
		{Name: "get_balance", Description: "One account's balance.", Operation: "read",
			Params: map[string]any{"account_id": tools.String("account id")}, Required: []string{"account_id"}},
		{Name: "transfer", Description: "Move money between the company's own accounts.", Operation: "transfer",
			Params: map[string]any{"from_account_id": tools.String("from"), "to_account_id": tools.String("to"),
				"amount_cents": tools.Integer("cents"), "description": tools.String("why")},
			Required: []string{"from_account_id", "to_account_id", "amount_cents", "description"}},
	}
}

func (b *fakeBank) Run(c tools.Call) (tools.Result, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch c.Name {
	case "list_accounts":
		return tools.Result{Output: []any{map[string]any{"id": "account_ops", "name": "Operating"},
			map[string]any{"id": "account_res", "name": "Reserve"}}}, nil
	case "get_balance":
		id := tools.Str(c.Args, "account_id")
		return tools.Result{Output: map[string]any{"account_id": id, "balance_cents": b.balances[id]}}, nil
	case "transfer":
		amt, _ := tools.Int(c.Args, "amount_cents")
		if amt < 1 || amt > 10000 {
			return tools.Result{}, fmt.Errorf("%w: amount_cents must be 1 to 10000", approval.ErrNotDispatched)
		}
		if !b.idem[c.IdempotencyKey] {
			b.idem[c.IdempotencyKey] = true
			b.balances[tools.Str(c.Args, "from_account_id")] -= amt
			b.balances[tools.Str(c.Args, "to_account_id")] += amt
			b.transfers = append(b.transfers, c.Args)
		}
		return tools.Result{Output: map[string]any{"status": "complete", "amount_cents": amt},
			Amount: fmt.Sprintf("%d.%02d USD (sandbox)", amt/100, amt%100)}, nil
	}
	return tools.Result{}, fmt.Errorf("no such tool %q", c.Name)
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
	brief := filepath.Join(t.TempDir(), "MANAGER_BRIEF.md")
	os.WriteFile(brief, []byte("Do the task."), 0o644)
	mc, seen := scriptedModel(t, script)
	o.Manager = &Manager{Model: mc, Toolsets: []tools.Toolset{fb}, BriefPath: brief, MaxSteps: 5}
	permitAll(t, o)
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
	full := o.Store.All()
	all := full[2:] // after the Director's operating parameters (permitAll)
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
	if p := entry.VerifyChain(full, false); len(p) > 0 {
		t.Fatal(p)
	}

	// Board review: the Director sees the manager's entries and decides. An answer with no
	// retain/replace decision does not count, so the next review covers the same range again.
	o.Model = &fakeModel{answers: []string{"I need more time.", "DECISION: retain\nFine.", "DECISION: replace\nNo."}}
	_, r, why, err := o.Review("claude")
	if err != nil || why != "" || Decision(r) != "" {
		t.Fatal(err, why, Decision(r))
	}
	_, r, why, err = o.Review("claude")
	if err != nil || why != "" {
		t.Fatal(err, why)
	}
	ri := o.Store.All()[int(r["refers_to"].(map[string]any)["seq"].(float64))]
	ctx := ri["input"].(map[string]any)["request"].(map[string]any)["context"].(map[string]any)
	rv := ctx["review_of"].(map[string]any)
	if rv["from_seq"] != float64(0) || rv["to_seq"] != float64(11) || rv["manager_id"] == nil {
		t.Errorf("review_of %v", rv)
	}
	if len(ctx["manager_activity"].([]any)) != 10 {
		t.Errorf("activity %d", len(ctx["manager_activity"].([]any)))
	}
	if Decision(r) != "retain" {
		t.Errorf("decision %q", Decision(r))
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
	// The replacement names only the original manager. The whole edition
	// remains suspended, as checked separately in the board tests.
	os.WriteFile(o.Manager.BriefPath, []byte("A new brief."), 0o644)
	if id2, _ := o.Manager.ID(); id2 == id || o.Standing(id2).Replaced {
		t.Fatal("the replacement should name the original manager")
	}
	if p := entry.VerifyChain(o.Store.All(), false); len(p) > 0 {
		t.Fatal(p)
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
	permitAll(t, o)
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
	// The next request keeps the useful status and has only a commitment for ship_to.
	sent, _ := json.Marshal((*seen)[1]["messages"])
	if strings.Contains(string(sent), "Lovelace") || strings.Contains(string(sent), "London") ||
		!strings.Contains(string(sent), "withheld") || !strings.Contains(string(sent), "shipped") {
		t.Error("model should see order status with the address withheld")
	}
	if p := entry.VerifyChain(o.Store.All(), false); len(p) > 0 {
		t.Fatal(p)
	}
	all := o.Store.All()[2:] // after the Director's operating parameters (permitAll)
	final := result["model_call"].(map[string]any)
	if final["request_body"] == nil || final["request_sha256"] == nil {
		t.Error("missing public model request or hash")
	}
	if all[3]["outcome"] != "pending" || all[4]["outcome"] != "failure" || all[3]["system"] != "none" {
		t.Errorf("unknown tool entries: %v %v", all[3], all[4])
	}
	if !strings.Contains(entry.Str(intent["input"].(map[string]any)["brief"].(map[string]any)["text"]), "## Tools: customers") {
		t.Error("toolset notes missing from the brief")
	}
}

// A model that repeats the entire tool message must not copy the customer into
// a public answer, reasoning, or a later tool call.
func TestManagerEchoesOnlyPublicToolData(t *testing.T) {
	o, _ := newOffice(t, signer(t))
	brief := filepath.Join(t.TempDir(), "brief")
	if err := os.WriteFile(brief, []byte("Check status."), 0600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []map[string]any `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		msg := map[string]any{"role": "assistant"}
		switch len(body.Messages) {
		case 2:
			msg["tool_calls"] = []any{toolCall("first", "get_order", `{"order_id":"o1"}`)}
		case 4:
			echo := entry.Str(body.Messages[3]["content"])
			msg["reasoning_content"] = echo
			msg["tool_calls"] = []any{toolCall("next", "get_order", echo)}
		default:
			msg["content"] = body.Messages[3]["content"]
		}
		json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": msg}}})
	}))
	defer srv.Close()
	mc := model.NewEndpoint(model.Endpoint{BaseURL: srv.URL, APIKey: "k", Model: "test/manager"}, nil)
	o.Manager = &Manager{Model: mc, Toolsets: []tools.Toolset{customers{}}, BriefPath: brief, MaxSteps: 5}
	permitAll(t, o)
	_, result, err := o.ManagerTask("claude", "Check order o1.", map[string]any{})
	if err != nil || result["outcome"] != "success" {
		t.Fatal(err, result["outcome"])
	}
	answer := entry.Str(result["output"].(map[string]any)["answer"])
	if !strings.Contains(answer, "shipped") || !strings.Contains(answer, "withheld") {
		t.Fatal("missing public order status or marker")
	}
	for seq := range o.Store.All() {
		e, err := o.readEntry(map[string]any{"seq": float64(seq)})
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(e)
		if strings.Contains(string(b), "Lovelace") || strings.Contains(string(b), "London") {
			t.Fatalf("private data in entry %d", seq)
		}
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
	permitAll(t, o)
	if _, _, err := o.ManagerTask("claude", "Check order o1.", map[string]any{}); err != nil {
		t.Fatal(err)
	}
	all := o.Store.All()
	logged, _ := json.Marshal(all)
	if strings.Contains(string(logged), "sk-test-office-secret-123") {
		t.Fatal("an office secret reached the log")
	}
	files, _ := filepath.Glob(filepath.Join(o.Private.Dir, "*.age"))
	if len(files) != 1 {
		t.Fatalf("want just the private file for the tool result, got %v", files)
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
	if !sawAddress || sawBody {
		t.Fatalf("address kept %v, full request body kept %v", sawAddress, sawBody)
	}
}

// Operating parameters: the office carries out only the tools the operating parameters in force permit,
// passes each its limits, and offers the model nothing else.
func TestOperatingParameters(t *testing.T) {
	script := func() []map[string]any {
		return []map[string]any{
			{"role": "assistant", "content": nil, "tool_calls": []any{
				toolCall("c1", "list_accounts", `{}`), toolCall("c2", "get_balance", `{"account_id":"account_ops"}`)}},
			{"role": "assistant", "content": "Done."},
		}
	}
	outcomes := func(o *Office, from int) []string {
		var out []string
		for _, e := range o.Store.All()[from:] {
			if e["kind"] == "result" && strings.HasPrefix(entry.Str(e["action"]), managerToolPrefix) {
				out = append(out, strings.TrimPrefix(entry.Str(e["action"]), managerToolPrefix)+" "+entry.Str(e["outcome"]))
			}
		}
		return out
	}

	// None in force: nothing is offered and nothing runs.
	o, _, seen := newManagerOffice(t, script())
	o2, _ := newOffice(t, signer(t))
	o2.Manager = o.Manager
	if _, _, err := o2.ManagerTask("rachel", "Check balances.", map[string]any{}); err != nil {
		t.Fatal(err)
	}
	if got := outcomes(o2, 0); strings.Join(got, ",") != "list_accounts failure,get_balance failure" {
		t.Fatalf("with no parameters: %v", got)
	}
	if (*seen)[0]["tools"] != nil {
		t.Error("tools were offered with no parameters in force")
	}

	// Only list_accounts permitted: get_balance is refused and not offered.
	o3, _ := newOffice(t, signer(t))
	o3.Manager = o.Manager
	mc, seen3 := scriptedModel(t, script())
	o3.Manager = &Manager{Model: mc, Toolsets: o.Manager.Toolsets, BriefPath: o.Manager.BriefPath, MaxSteps: 5}
	ps := permit(t, o3, map[string]any{"list_accounts": map[string]any{}})
	from := len(o3.Store.All())
	intent, _, err := o3.ManagerTask("rachel", "Check balances.", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if got := outcomes(o3, from); strings.Join(got, ",") != "list_accounts success,get_balance failure" {
		t.Fatalf("with list_accounts only: %v", got)
	}
	if n := len((*seen3)[0]["tools"].([]any)); n != 1 {
		t.Errorf("offered %d tools, want 1", n)
	}
	if intent["input"].(map[string]any)["operating_parameters"].(map[string]any)["seq"] != float64(ps) {
		t.Errorf("task intent does not name the parameters: %v", intent["input"].(map[string]any)["operating_parameters"])
	}
	for _, e := range o3.Store.All()[from:] {
		if e["kind"] == "intent" && e["action"] == managerToolPrefix+"list_accounts" {
			if e["input"].(map[string]any)["parameters_seq"] != float64(ps) {
				t.Errorf("tool intent does not name the parameters: %v", e["input"])
			}
		}
	}
}

// The manager's model and step limit come from the operating parameters: with no manager model in
// force the manager cannot run; with one, the office makes that model and uses its step limit.
func TestManagerModelFromParameters(t *testing.T) {
	o, _, _ := newManagerOffice(t, nil)
	mc, _ := scriptedModel(t, []map[string]any{{"role": "assistant", "content": "Done."}})
	var ids []string
	o.Manager.NewModel = func(id string) *model.Client { ids = append(ids, id); return mc }
	if _, _, err := o.ManagerTask("rachel", "Check balances.", map[string]any{}); err == nil ||
		!strings.Contains(err.Error(), "manager.model") {
		t.Fatalf("no manager model in force should stop the manager: %v", err)
	}
	fm := o.Model.(*fakeModel)
	fm.answers = append([]string{"DECISION: authorize"}, fm.answers...)
	if _, _, err := o.Decide("test", map[string]any{"question": "Set the operating parameters?",
		"context": map[string]any{"proposal": map[string]any{"kind": approval.ParametersKind,
			"tools":   map[string]any{"list_accounts": map[string]any{}},
			"manager": map[string]any{"model": "vendor/m1", "max_steps": 1.0}}}}); err != nil {
		t.Fatal(err)
	}
	if _, res, err := o.ManagerTask("rachel", "Check balances.", map[string]any{}); err != nil || res["outcome"] != "success" {
		t.Fatal(err, res)
	}
	m, err := o.CurrentManager()
	if err != nil || m.MaxSteps != 1 || len(ids) < 1 || ids[len(ids)-1] != "vendor/m1" {
		t.Fatalf("steps %v ids %v err %v", m, ids, err)
	}
}

type lostTransfer struct{ *fakeBank }

func (b lostTransfer) Run(c tools.Call) (tools.Result, error) {
	if _, err := b.fakeBank.Run(c); err != nil {
		return tools.Result{}, err
	}
	return tools.Result{}, fmt.Errorf("timeout after synthetic transfer (private detail)")
}

func TestManagerTimeoutSpendsCitation(t *testing.T) {
	const args = `{"authorization_seq":1,"amount_cents":5,"from_account_id":"account_ops","to_account_id":"account_res"}`
	o, bank, seen := newManagerOffice(t, []map[string]any{
		{"role": "assistant", "tool_calls": []any{toolCall("a", "transfer", args), toolCall("b", "transfer", args)}},
		{"role": "assistant", "content": "finished"},
	})
	o.Manager.Toolsets = []tools.Toolset{lostTransfer{bank}}
	if _, _, err := o.ManagerTask("test", "mock", nil); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range o.Store.All() {
		if e["action"] == managerToolPrefix+"transfer" && e["kind"] == "result" {
			got = append(got, entry.Str(e["outcome"]))
		}
	}
	raw, _ := json.Marshal(seen)
	if len(bank.transfers) != 1 || strings.Join(got, ",") != "unknown,failure" || strings.Contains(string(raw), "private detail") {
		t.Fatalf("transfers %d, outcomes %v", len(bank.transfers), got)
	}
	if err := approval.Used(o.Store.All(), 1, "other", ""); err == nil {
		t.Fatal("cross-tool reuse")
	}
}
