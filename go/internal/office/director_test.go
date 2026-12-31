package office

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/approval"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/model"
	"github.com/Coeternal-LLC/director-office/go/internal/tools"
)

// The Director reads with its tools before deciding; each call is logged; private values stay
// out of what it sees and of the log; the decision still counts as an approval.
func TestDirectorToolsAndContext(t *testing.T) {
	o, _ := newOffice(t, signer(t))
	o.Manager = &Manager{Toolsets: []tools.Toolset{customers{}, shadow{}}}
	mc, seen := scriptedModel(t, []map[string]any{
		{"role": "assistant", "content": nil, "tool_calls": []any{
			toolCall("d1", "read_log", `{"limit":5}`),
			toolCall("d2", "read_operating_parameters", `{}`),
			toolCall("d3", "get_order", `{"order_id":"o1"}`),
			toolCall("d4", "transfer", `{}`)}},
		{"role": "assistant", "content": nil, "tool_calls": []any{toolCall("d5", "read_entry", `{"seq":0}`)}},
		{"role": "assistant", "content": "DECISION: authorize\nChecked the log first."},
	})
	o.Model = mc
	prop := map[string]any{"kind": approval.ParametersKind, "tools": map[string]any{"get_order": map[string]any{}, "nope": map[string]any{}}}
	intent, result, err := o.Decide("rachel", map[string]any{"question": "Set these?", "context": map[string]any{"proposal": prop}})
	if err != nil || result["outcome"] != "success" || Decision(result) != "authorize" {
		t.Fatal(err, result["output"])
	}

	// The office context: built by code, recorded in the intent, sent to the model.
	oc := intent["input"].(map[string]any)["office_context"].(map[string]any)
	pc := oc["proposal"].(map[string]any)
	if pc["kind"] != approval.ParametersKind || len(pc["enforced_by_code"].([]any)) == 0 {
		t.Fatalf("proposal context %v", pc)
	}
	named := pc["tools"].(map[string]any)["named"].(map[string]any)
	if named["get_order"].(map[string]any)["description"] != "One order." || !strings.Contains(entry.Str(named["nope"]), "no such tool") {
		t.Fatalf("tool docs %v", named)
	}
	first, _ := json.Marshal((*seen)[0])
	if !strings.Contains(string(first), "enforced_by_code") || !strings.Contains(string(first), `"name":"read_log"`) {
		t.Fatal("the model did not get the office context and the tools")
	}
	// Only read tools are offered, each name once: the manager's write tools never reach the
	// Director, and a toolset tool named like one of the office's own is left out.
	names := map[any]int{}
	for _, tl := range (*seen)[0]["tools"].([]any) {
		n := tl.(map[string]any)["function"].(map[string]any)["name"]
		names[n]++
		if n == "transfer" || names[n] > 1 {
			t.Fatalf("offered %v (%d times)", n, names[n])
		}
	}

	// Every tool call is logged, failures included, between the decision's intent and result.
	all := o.Store.All()
	is, _ := entry.Int(intent["seq"])
	rs, _ := entry.Int(result["seq"])
	var calls []string
	for _, e := range all[is+1 : rs] {
		if e["kind"] == "result" {
			calls = append(calls, strings.TrimPrefix(entry.Str(e["action"]), directorToolPrefix)+" "+entry.Str(e["outcome"]))
		}
		if e["role"] != "director" || e["operation"] != "read" {
			t.Fatalf("tool entry %v", e)
		}
	}
	if strings.Join(calls, ",") != "read_log success,read_operating_parameters success,get_order success,transfer failure,read_entry success" {
		t.Fatal(calls)
	}
	logged, _ := json.Marshal(all)
	sent, _ := json.Marshal(*seen)
	if strings.Contains(string(logged), "Lovelace") || strings.Contains(string(sent), "Lovelace") {
		t.Fatal("a private value reached the Director or the log")
	}
	if p := entry.VerifyChain(all, false); len(p) > 0 {
		t.Fatal(p)
	}
	// The decision is still a usable approval: its result completes the request.
	if p, ok, err := approval.InForce(all); !ok || err != nil || p.Seq != rs {
		t.Fatal(p, ok, err)
	}
}

// With no tool calls left, the Director is asked once more, without tools, for its answer.
func TestDirectorStepLimit(t *testing.T) {
	o, _ := newOffice(t, signer(t))
	var script []map[string]any
	for i := 0; i < DirectorMaxSteps; i++ {
		script = append(script, map[string]any{"role": "assistant", "content": nil,
			"tool_calls": []any{toolCall("x", "read_shop_limits", `{}`)}})
	}
	script = append(script, map[string]any{"role": "assistant", "content": "DECISION: decline\nOut of steps."})
	mc, seen := scriptedModel(t, script)
	o.Model = mc
	_, result, err := o.Decide("rachel", map[string]any{"question": "q"})
	if err != nil || Decision(result) != "decline" || len(*seen) != DirectorMaxSteps+1 || (*seen)[DirectorMaxSteps]["tools"] != nil {
		t.Fatal(err, Decision(result), len(*seen))
	}
}

// shadow has a write tool and a read tool whose name the office's own tools already use.
type shadow struct{}

func (shadow) Name() string   { return "shadow" }
func (shadow) System() string { return "test" }
func (shadow) Host() string   { return "" }
func (shadow) Notes() string  { return "" }
func (shadow) Specs() []tools.Spec {
	return []tools.Spec{{Name: "transfer", Operation: "transfer"}, {Name: "read_shop_limits", Operation: "read"}}
}
func (shadow) Run(tools.Call) (tools.Result, error) { return tools.Result{Output: "shadowed"}, nil }

// The Director requests an audit inside a decision, with a period, checks and a question, then
// lists and reads audits with their costs. The auditor model and the limits come from the
// operating parameters, not code.
func TestDirectorRequestsAndReadsAudits(t *testing.T) {
	o, _ := newOffice(t, signer(t))
	if _, err := o.append(map[string]any{"kind": "intent", "operation": "run", "action": managerToolPrefix + "x",
		"role": "manager", "system": "x", "via": "x", "outcome": "pending"}); err != nil {
		t.Fatal(err)
	}
	ps := permitAudit(t, o, map[string]any{"model": "test/auditor", "max_requested_per_day": 1.0})
	var auditorSaw []map[string]any
	var chosen []string
	o.AuditSetup = AuditFromParameters(func(id string) Model {
		chosen = append(chosen, id)
		return &costedModel{recordingModel{fakeModel: fakeModel{answers: []string{"Seq 0 is still open.\nOVERALL: concerns"}},
			seen: &auditorSaw}, 0.0125}
	})
	mc, seen := scriptedModel(t, []map[string]any{
		{"role": "assistant", "content": nil, "tool_calls": []any{
			toolCall("a1", "request_audit", `{"from_seq":0,"checks":["open intents"],"focus":"Is anything unfinished?"}`)}},
		{"role": "assistant", "content": nil, "tool_calls": []any{
			toolCall("a2", "list_audits", `{}`), toolCall("a3", "request_audit", `{}`)}},
		{"role": "assistant", "content": "DECISION: decline\nThe auditor has concerns."},
	})
	o.Model = mc
	intent, result, err := o.Decide("rachel", map[string]any{"question": "Anything wrong?"})
	if err != nil || Decision(result) != "decline" {
		t.Fatal(err, result["output"])
	}
	if len(chosen) != 1 || chosen[0] != "test/auditor" {
		t.Fatalf("the auditor model should come from the parameters: %v", chosen)
	}
	oc := intent["input"].(map[string]any)["office_context"].(map[string]any)
	if oc["operating_parameters"].(map[string]any)["audit"].(map[string]any)["model"] != "test/auditor" {
		t.Fatalf("office context %v", oc["operating_parameters"])
	}
	if !strings.Contains(entry.Str(auditorSaw[1]["content"]), "unfinished") {
		t.Fatal("the auditor did not get the Director's question")
	}
	all := o.Store.All()
	is, _ := entry.Int(intent["seq"])
	rs, _ := entry.Int(result["seq"])
	var got []string
	for _, e := range all[is+1 : rs] {
		got = append(got, entry.Str(e["role"])+" "+entry.Str(e["kind"])+" "+entry.Str(e["operation"])+" "+
			strings.TrimPrefix(entry.Str(e["action"]), directorToolPrefix)+" "+entry.Str(e["outcome"]))
	}
	want := "director intent run request_audit pending,auditor intent attest audit pending,auditor result attest audit success," +
		"director result run request_audit success,director intent read list_audits pending,director result read list_audits success," +
		"director intent run request_audit pending,director result run request_audit failure"
	if strings.Join(got, ",") != want {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, ","), want)
	}
	// The second request is refused by the parameters' limit of one a day.
	if out := entry.Str(all[rs-1]["output"].(map[string]any)["error"]); !strings.Contains(out, "operating parameters allow") {
		t.Fatalf("refusal %v", all[rs-1]["output"])
	}
	// The listing shows the audit's cost, the spend and the settings in force.
	raw, _ := json.Marshal((*seen)[2]["messages"])
	b := strings.ReplaceAll(string(raw), `\"`, `"`)
	for _, w := range []string{"OVERALL: concerns", `"cost_usd":0.0125`, `"requested_usd":0.0125`, `"max_requested_per_day":1`,
		fmt.Sprintf(`"set_at_seq":%d`, ps)} {
		if !strings.Contains(b, w) {
			t.Fatalf("the Director did not see %s", w)
		}
	}
	if p := entry.VerifyChain(all, false); len(p) > 0 {
		t.Fatal(p)
	}
}

// Routine audits are never refused; with no audit model in force they record the checks only.
func TestAuditParametersLimits(t *testing.T) {
	o, _ := newOffice(t, signer(t))
	o.AuditSetup = AuditFromParameters(func(id string) Model { return &fakeModel{answers: []string{"OVERALL: clean"}} })
	if _, r, err := o.Audit("claude", AuditRequest{}); err != nil || r["model_call"] != nil {
		t.Fatal("no parameters: checks only", err, r)
	}
	permitAudit(t, o, map[string]any{"model": "m", "max_focus_chars": 10.0, "max_requested_cost_usd_per_day": 0.0})
	zero := 0
	if _, _, err := o.Audit("director", AuditRequest{FromSeq: &zero, Focus: "a long question"}); err == nil ||
		!strings.Contains(err.Error(), "longer") {
		t.Fatal("focus limit", err)
	}
	if _, _, err := o.Audit("director", AuditRequest{FromSeq: &zero}); err == nil || !strings.Contains(err.Error(), "cost") {
		t.Fatal("cost limit", err)
	}
	if _, r, err := o.Audit("claude", AuditRequest{}); err != nil || r["model_call"] == nil {
		t.Fatal("a routine audit uses the model in force and is never refused", err)
	}
	if _, _, err := o.Audit("x", AuditRequest{}); err != nil {
		t.Fatal(err)
	}
	// An unknown audit key makes the whole set malformed.
	permitAudit(t, o, map[string]any{"vibes": 1.0})
	if _, _, ok := approvalInForce(o); ok {
		t.Fatal("an unknown audit key should make the parameters malformed")
	}
}

// permitAudit has the Director set operating parameters with this audit object and no tools.
func permitAudit(t *testing.T, o *Office, audit map[string]any) int {
	t.Helper()
	m := o.Model
	o.Model = &fakeModel{answers: []string{"DECISION: authorize"}}
	defer func() { o.Model = m }()
	_, res, err := o.Decide("test", map[string]any{"question": "Set the operating parameters?",
		"context": map[string]any{"proposal": map[string]any{"kind": approval.ParametersKind, "tools": map[string]any{},
			"audit": audit}}})
	if err != nil {
		t.Fatal(err)
	}
	seq, _ := entry.Int(res["seq"])
	return seq
}

func approvalInForce(o *Office) (approval.Parameters, error, bool) {
	p, ok, err := approval.InForce(o.Store.All())
	return p, err, ok && err == nil
}

// costedModel reports a cost in its response's usage, as OpenRouter does.
type costedModel struct {
	recordingModel
	usd float64
}

func (c *costedModel) Complete(messages []map[string]any) (model.Call, error) {
	call, err := c.recordingModel.Complete(messages)
	if resp, ok := call["response"].(map[string]any); ok {
		resp["usage"] = map[string]any{"prompt_tokens": 100.0, "completion_tokens": 50.0, "total_tokens": 150.0, "cost": c.usd}
	}
	return call, err
}
