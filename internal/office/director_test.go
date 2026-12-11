package office

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Coeternal-LLC/director-office/internal/approval"
	"github.com/Coeternal-LLC/director-office/internal/entry"
	"github.com/Coeternal-LLC/director-office/internal/tools"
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
// reads audits back; the audit's entries sit inside the decision, and the cap is the office's.
func TestDirectorRequestsAndReadsAudits(t *testing.T) {
	o, _ := newOffice(t, signer(t))
	if _, err := o.append(map[string]any{"kind": "intent", "operation": "run", "action": managerToolPrefix + "x",
		"role": "manager", "system": "x", "via": "x", "outcome": "pending"}); err != nil {
		t.Fatal(err)
	}
	var auditorSaw []map[string]any
	o.Auditor = &recordingModel{fakeModel: fakeModel{answers: []string{"Seq 0 is still open.\nOVERALL: concerns"}}, seen: &auditorSaw}
	mc, seen := scriptedModel(t, []map[string]any{
		{"role": "assistant", "content": nil, "tool_calls": []any{
			toolCall("a1", "request_audit", `{"from_seq":0,"checks":["open intents"],"focus":"Is anything unfinished?"}`)}},
		{"role": "assistant", "content": nil, "tool_calls": []any{
			toolCall("a2", "read_audits", `{}`), toolCall("a3", "read_audit", `{"seq":3}`)}},
		{"role": "assistant", "content": "DECISION: decline\nThe auditor has concerns."},
	})
	o.Model = mc
	intent, result, err := o.Decide("rachel", map[string]any{"question": "Anything wrong?"})
	if err != nil || Decision(result) != "decline" {
		t.Fatal(err, result["output"])
	}
	if oc := intent["input"].(map[string]any)["office_context"].(map[string]any); oc["latest_audit"] != "none yet" {
		t.Fatalf("latest_audit %v", oc["latest_audit"])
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
			strings.TrimPrefix(entry.Str(e["action"]), directorToolPrefix))
	}
	want := "director intent run request_audit,auditor intent attest audit,auditor result attest audit," +
		"director result run request_audit,director intent read read_audits,director result read read_audits," +
		"director intent read read_audit,director result read read_audit"
	if strings.Join(got, ",") != want {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, ","), want)
	}
	audit := all[is+2]["input"].(map[string]any)
	if req := audit["request"].(map[string]any); req["decision_seq"] != float64(is) || audit["caller"] != "director" {
		t.Fatalf("audit input %v", audit)
	}
	tool := (*seen)[2]["messages"]
	if b, _ := json.Marshal(tool); !strings.Contains(string(b), "OVERALL: concerns") {
		t.Fatal("the findings did not reach the Director")
	}
	if p := entry.VerifyChain(all, false); len(p) > 0 {
		t.Fatal(p)
	}
}
