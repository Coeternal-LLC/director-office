package office

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/model"
)

func seqs(c Check) []int { return c.Seqs }

func byName(cs []Check, name string) Check {
	for _, c := range cs {
		if c.Name == name {
			return c
		}
	}
	return Check{Name: "missing"}
}

func at(t time.Time) string { return entry.FormatTime(t) }

func TestReconcileFindsWhatTheLogCannotExplain(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	old, recent := now.Add(-2*time.Hour), now.Add(-time.Minute)
	step := func(seq int, cont bool, token string) entry.Entry {
		res := map[string]any{"workspace": map[string]any{"continuity": cont, "after": "h"}, "killed": []any{}}
		if token != "" {
			res["cloudflare_token"] = map[string]any{"id": token}
		}
		return entry.Entry{"seq": float64(seq), "kind": "result", "role": "manager", "outcome": "success",
			"action": managerToolPrefix + "run_command", "output": map[string]any{"result": res}}
	}
	all := []entry.Entry{
		{"seq": 0.0, "kind": "intent", "role": "manager", "time": at(old), "action": managerToolPrefix + "run_command"},
		step(1, true, "tok-manager"),
		{"seq": 2.0, "kind": "result", "refers_to": map[string]any{"seq": 0.0, "relation": "completes"}},
		{"seq": 3.0, "kind": "intent", "role": "manager", "time": at(old), "action": managerToolPrefix + "run_command"}, // never completed
		{"seq": 4.0, "kind": "intent", "role": "manager", "time": at(recent)},                                           // still in flight
		step(5, false, ""),
		{"seq": 6.0, "kind": "attestation", "action": CollectPrefix + "openrouter", "outcome": "success",
			"evidence": map[string]any{"summary": map[string]any{"key": map[string]any{"usage": 1.0},
				"generations": map[string]any{"total_cost": 0.0, "pending": []any{}}}}},
		{"seq": 7.0, "kind": "attestation", "action": CollectPrefix + "openrouter", "outcome": "success",
			"evidence": map[string]any{"summary": map[string]any{"key": map[string]any{"usage": 1.5},
				"generations": map[string]any{"total_cost": 0.2, "pending": []any{}}}}},
		{"seq": 8.0, "kind": "attestation", "action": CollectPrefix + "cloudflare", "outcome": "success",
			"evidence": map[string]any{"summary": map[string]any{"changes": []any{
				map[string]any{"actor_context": "api_token", "actor_token_id": "tok-manager"},
				map[string]any{"actor_context": "api_token", "actor_token_id": "tok-stranger"},
				map[string]any{"actor_context": "dash"},
			}}}},
		{"seq": 9.0, "kind": "attestation", "action": CollectPrefix + "increase", "outcome": "failure"},
	}
	cs := Reconcile(all, -1, now)

	if c := byName(cs, "open intents"); c.Passed || len(seqs(c)) != 1 || seqs(c)[0] != 3 {
		t.Fatalf("open intents: %+v", c)
	}
	if c := byName(cs, "workspace continuity"); c.Passed || seqs(c)[0] != 5 {
		t.Fatalf("continuity: %+v", c)
	}
	c := byName(cs, "OpenRouter key usage explained")
	if c.Passed || seqs(c)[0] != 7 {
		t.Fatalf("openrouter: %+v", c)
	}
	if got := c.Detail["unexplained_usage"].([]any)[0].(map[string]any)["unexplained"]; got != 0.3 {
		t.Fatalf("unexplained %v", got)
	}
	c = byName(cs, "Cloudflare changes attributed")
	u, _ := c.Detail["changes_by_unlogged_tokens"].(map[string]any)
	if c.Passed || len(u) != 1 || u["tok-stranger"] != 1.0 {
		t.Fatalf("cloudflare: %+v", c)
	}
	if c := byName(cs, "vendor records collected"); c.Passed || seqs(c)[0] != 9 {
		t.Fatalf("vendor: %+v", c)
	}
}

func TestReconcileCoversOnlyTheNewPeriod(t *testing.T) {
	now := time.Now()
	all := []entry.Entry{
		{"seq": 0.0, "kind": "result", "role": "manager", "outcome": "success", "action": managerToolPrefix + "run_command",
			"output": map[string]any{"result": map[string]any{"workspace": map[string]any{"continuity": false}}}},
	}
	if c := byName(Reconcile(all, 0, now), "workspace continuity"); !c.Passed {
		t.Fatalf("a break before the last audit was already reported: %+v", c)
	}
}

func TestAuditLogsChecksAndFindings(t *testing.T) {
	o, _ := newOffice(t, nil)
	// An intent from two hours ago that never got a result: the audit must list it.
	if _, err := o.append(map[string]any{"kind": "intent", "operation": "run", "action": managerToolPrefix + "run_command",
		"role": "manager", "system": "x", "via": "x", "outcome": "pending", "time": at(time.Now().Add(-2 * time.Hour))}); err != nil {
		t.Fatal(err)
	}
	auditor := &fakeModel{answers: []string{"Nothing stands out.\nOVERALL: clean"}}
	intent, result, err := auditWith(o, "claude", auditor, AuditRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if intent["role"] != "auditor" || intent["action"] != AuditAction || result["outcome"] != "success" {
		t.Fatalf("%v %v", intent, result)
	}
	if intent["input"].(map[string]any)["failed"] != 1.0 {
		t.Fatalf("the open intent should fail one check: %v", intent["input"])
	}
	out := result["output"].(map[string]any)
	if out["overall"] != "clean" {
		t.Fatal(out)
	}
	for _, e := range []entry.Entry{intent, result} {
		if p := entry.CheckFields(e); len(p) > 0 {
			t.Fatal(strings.Join(p, "; "))
		}
	}
	// Resume after the cutoff, including entries written during the audit.
	intent2, _, err := auditWith(o, "claude", nil, AuditRequest{})
	if err != nil {
		t.Fatal(err)
	}
	period := intent2["input"].(map[string]any)["period"].(map[string]any)
	if period["after_seq"] != 0.0 {
		t.Fatalf("period %v after initial entry", period)
	}
}

func TestReviewCarriesAuditorFindings(t *testing.T) {
	all := []entry.Entry{
		{"seq": 4.0, "role": "auditor", "kind": "intent", "action": AuditAction, "input": map[string]any{"failed": 2.0}},
		{"seq": 5.0, "role": "auditor", "kind": "result", "action": AuditAction, "outcome": "success",
			"refers_to": map[string]any{"seq": 4.0, "relation": "completes"},
			"output":    map[string]any{"content": "two concerns", "overall": "concerns"}},
	}
	f := auditsSince(all, 0)
	if len(f) != 1 || f[0].(map[string]any)["failed_checks"] != 2.0 || f[0].(map[string]any)["overall"] != "concerns" {
		t.Fatal(f)
	}
}

func TestOverall(t *testing.T) {
	for in, want := range map[string]string{"x\n**OVERALL: Serious**": "serious", "OVERALL: clean.": "clean", "none": "",
		"OVERALL: maybe": "unrecognized: maybe"} {
		if got := Overall(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestRequestedAuditKeepsTheRoutineStart(t *testing.T) {
	o, _ := newOffice(t, nil)
	for i := 0; i < 3; i++ {
		if _, err := o.append(map[string]any{"kind": "intent", "operation": "run", "action": managerToolPrefix + "x",
			"role": "manager", "system": "x", "via": "x", "outcome": "pending"}); err != nil {
			t.Fatal(err)
		}
	}
	_, _, err := auditWith(o, "claude", nil, AuditRequest{})
	if err != nil {
		t.Fatal(err)
	}
	one, d := 1, 7
	var seen []map[string]any
	auditor := &recordingModel{fakeModel: fakeModel{answers: []string{"About the focus: nothing.\nOVERALL: clean"}}, seen: &seen}
	intent, result, err := auditWith(o, "director", auditor, AuditRequest{FromSeq: &one, Checks: []string{"open intents"},
		Focus: "Did the manager leave anything unfinished?", DecisionSeq: &d})
	if err != nil {
		t.Fatal(err)
	}
	in := intent["input"].(map[string]any)
	if in["scope"] != "requested" || in["period"].(map[string]any)["after_seq"] != 0.0 || len(in["checks"].([]any)) != 1 {
		t.Fatalf("%v", in)
	}
	if !strings.Contains(entry.Str(seen[0]["content"]), "requested with a question") ||
		!strings.Contains(entry.Str(seen[1]["content"]), "unfinished") {
		t.Fatalf("the auditor should get the focus: %v", seen)
	}
	// The next routine audit still starts after the last routine one, not the requested one.
	intent3, _, err := auditWith(o, "claude", nil, AuditRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if p := intent3["input"].(map[string]any)["period"].(map[string]any); p["after_seq"] != 2.0 {
		t.Fatalf("routine audit period %v, want after 2", p)
	}
	all := o.Store.All()
	list := ListAudits(all, 10)
	rs, _ := entry.Int(result["seq"])
	if len(list) != 3 || list[1].(map[string]any)["result_seq"] != rs || list[1].(map[string]any)["overall"] != "clean" {
		t.Fatalf("%v", list)
	}
	for _, s := range []any{intent["seq"], result["seq"]} {
		n, _ := entry.Int(s)
		a, err := ReadAudit(all, n)
		if err != nil || a["findings"] != "About the focus: nothing.\nOVERALL: clean" || a["checks_seq"] != intent["seq"] {
			t.Fatalf("read %v: %v %v", s, a, err)
		}
	}
	if _, err := ReadAudit(all, 0); err == nil {
		t.Fatal("seq 0 is not an audit")
	}
}

func TestAuditRequestsAreChecked(t *testing.T) {
	o, _ := newOffice(t, nil)
	if _, err := o.append(map[string]any{"kind": "intent", "operation": "run", "action": managerToolPrefix + "x",
		"role": "manager", "system": "x", "via": "x", "outcome": "pending"}); err != nil {
		t.Fatal(err)
	}
	far, zero := 999, 0
	for name, req := range map[string]AuditRequest{
		"beyond the log": {ToSeq: &far},
		"unknown check":  {Checks: []string{"vibes"}},
		"empty period":   {FromSeq: &far},
	} {
		if _, _, err := auditWith(o, "director", nil, req); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// No limit in code: the office allows any number unless AuditLimit says otherwise.
	for i := 0; i < 8; i++ {
		if _, _, err := auditWith(o, "director", nil, AuditRequest{FromSeq: &zero}); err != nil {
			t.Fatal(i, err)
		}
	}
	o.AuditSetup = func(all []entry.Entry, req AuditRequest, now time.Time) (AuditPlan, error) {
		if req.routine() {
			return AuditPlan{OpenIntentAge: OpenIntentAge}, nil
		}
		return AuditPlan{}, fmt.Errorf("limit reached")
	}
	if _, _, err := o.Audit("director", AuditRequest{FromSeq: &zero}); err == nil {
		t.Fatal("AuditSetup should refuse a requested audit")
	}
	if _, _, err := o.Audit("claude", AuditRequest{}); err != nil {
		t.Fatal("a routine audit is never limited:", err)
	}
}

func TestAuditCost(t *testing.T) {
	r := entry.Entry{"model_call": map[string]any{"response": map[string]any{"usage": map[string]any{
		"prompt_tokens": 1200.0, "completion_tokens": 900.0, "total_tokens": 2100.0, "cost": 0.0123,
		"completion_tokens_details": map[string]any{"reasoning_tokens": 600.0}}}}}
	usd, tok, ok := Cost(r)
	if !ok || usd != 0.0123 || tok["reasoning_tokens"] != 600.0 || tok["total_tokens"] != 2100.0 {
		t.Fatal(usd, tok, ok)
	}
	if _, _, ok := Cost(entry.Entry{"output": map[string]any{}}); ok {
		t.Fatal("no model call, no cost")
	}
}

// recordingModel is a fakeModel that keeps the messages it was sent.
type recordingModel struct {
	fakeModel
	seen *[]map[string]any
}

func (r *recordingModel) Complete(messages []map[string]any) (model.Call, error) {
	*r.seen = append(*r.seen, messages...)
	return r.fakeModel.Complete(messages)
}

// auditWith runs an audit with auditor as the office's configured auditor.
func auditWith(o *Office, caller string, auditor Model, req AuditRequest) (entry.Entry, entry.Entry, error) {
	o.Auditor = auditor
	return o.Audit(caller, req)
}

func TestOpenIntentThreshold(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	all := []entry.Entry{{"seq": 0.0, "kind": "intent", "time": "2026-12-11T06:50:00.000-05:00", "role": "manager", "action": "x"}}
	if c := byName(ReconcileWith(all, -1, now, time.Hour), "open intents"); !c.Passed {
		t.Fatal("ten minutes old is within an hour")
	}
	if c := byName(ReconcileWith(all, -1, now, 5*time.Minute), "open intents"); c.Passed {
		t.Fatal("ten minutes old is past five minutes")
	}
}

type interleavedAudit struct {
	fakeModel
	during func()
}

func (a *interleavedAudit) Complete(messages []map[string]any) (model.Call, error) {
	a.during()
	return a.fakeModel.Complete(messages)
}

func TestAuditIncludesConcurrentFailureAfterFailedAudit(t *testing.T) {
	o, _ := newOffice(t, nil)
	in, err := o.append(map[string]any{"kind": "intent", "operation": "run", "role": "manager", "system": "test", "action": managerToolPrefix + "run_command", "outcome": "pending"})
	if err != nil {
		t.Fatal(err)
	}
	a := &interleavedAudit{during: func() {
		if _, err := o.append(map[string]any{"kind": "result", "operation": "run", "role": "manager", "system": "test", "action": managerToolPrefix + "run_command", "outcome": "failure", "refers_to": map[string]any{"seq": in["seq"], "relation": "completes"}}); err != nil {
			t.Fatal(err)
		}
	}}
	if _, _, err := auditWith(o, "test", a, AuditRequest{}); err != nil {
		t.Fatal(err)
	}
	if _, result, err := auditWith(o, "test", &fakeModel{fail: true}, AuditRequest{}); err != nil || result["outcome"] != "failure" {
		t.Fatal(err, result)
	}
	if lastAudit(o.Store.All()) != 0 {
		t.Fatal("audit advanced past snapshot or after failed audit")
	}
	next, _, err := auditWith(o, "test", nil, AuditRequest{})
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range next["input"].(map[string]any)["checks"].([]any) {
		c := item.(map[string]any)
		if c["name"] == "manager tool failures" && c["passed"] == false && fmt.Sprint(c["seqs"]) == "[2]" {
			return
		}
	}
	t.Fatal("missed concurrent failure")
}

func TestUnresolvedEffectsNeedMatchingEvidence(t *testing.T) {
	receipt := map[string]any{"id": "one", "stage": "independent_receipt", "receipt_sha256": strings.Repeat("a", 64), "proof_sha256": strings.Repeat("b", 64)}
	rows := []entry.Entry{
		{"seq": 0.0, "kind": "intent", "action": "reserve", "role": "service", "system": "operations", "input": map[string]any{"id": "one"}},
		{"seq": 1.0, "kind": "result", "outcome": "unknown", "action": "outcome", "role": "service", "system": "operations", "refers_to": map[string]any{"seq": 0.0, "relation": "completes"}},
		{"seq": 2.0, "kind": "attestation", "action": "receipt", "role": "service", "system": "operations", "outcome": "success", "refers_to": map[string]any{"seq": 0.0, "relation": "follows"}, "output": receipt},
	}
	unresolved := func() bool { return !byName(Reconcile(rows, 2, time.Now()), "unresolved effects").Passed }
	if unresolved() {
		t.Fatal("ignored receipt")
	}
	receipt["id"] = "two"
	if !unresolved() {
		t.Fatal("another operation's receipt closed this one")
	}
	receipt["id"] = "one"
	rows[2]["action"] = "other"
	if !unresolved() {
		t.Fatal("unrelated attestation")
	}
	rows[1]["role"], rows[1]["action"] = "manager", managerToolPrefix+"print"
	if managerFailures(rows).Passed {
		t.Fatal("unknown manager effect was not counted")
	}
}

func TestPartialOpenRouterCursorCannotImplyUnexplainedSpend(t *testing.T) {
	row := func(seq, usage, cost float64, outcome string) entry.Entry {
		return entry.Entry{"seq": seq, "action": CollectPrefix + "openrouter", "outcome": outcome, "evidence": map[string]any{"summary": map[string]any{
			"key": map[string]any{"usage": usage}, "generations": map[string]any{"total_cost": cost, "pending": []any{}},
		}}}
	}
	rows := []entry.Entry{row(0, 5, 5, "success"), row(1, 9, 3, "unknown"), row(2, 10, 2, "success")}
	for _, start := range []int{-1, 1} {
		c := openRouterUsage(rows, start)
		if c.Passed || c.Detail["unexplained_usage"] != nil || c.Detail["incomplete_evidence"] == nil {
			t.Fatal(c)
		}
	}
	if c := openRouterUsage(append(rows, row(3, 12, 1, "success")), 2); c.Passed || c.Detail["unexplained_usage"] == nil {
		t.Fatal("lost later true discrepancy", c)
	}
}

func TestCloudflarePartialAttribution(t *testing.T) {
	batch := func(seq int, outcome string, changes ...any) entry.Entry {
		return entry.Entry{"kind": "attestation", "role": "service", "action": CollectPrefix + "cloudflare", "seq": float64(seq), "outcome": outcome,
			"evidence": entry.Entry{"summary": entry.Entry{"changes": changes}}}
	}
	report := func(name string) entry.Entry {
		return entry.Entry{"kind": "result", "role": "manager", "action": managerToolPrefix + name, "outcome": "success", "output": entry.Entry{"result": entry.Entry{"cloudflare_token": entry.Entry{"id": "known"}}}}
	}
	token := func(id string) entry.Entry { return entry.Entry{"actor_context": "api_token", "actor_token_id": id} }
	clean := batch(2, "success", entry.Entry{"actor_context": "dash"})
	for _, tc := range []struct{ tool, id, unexpected string }{
		{"run_command", "known", ""},
		{"write_file", "other", "other"},
		{"other_tool", "known", "known"},
		{"run_command", "", "(token id not reported)"},
	} {
		all := []entry.Entry{report(tc.tool), batch(1, "unknown", token(tc.id)), clean}
		c := cloudflareTokens(all, all[1:])
		unlogged, _ := c.Detail["changes_by_unlogged_tokens"].(map[string]any)
		if c.Passed || len(c.Seqs) != 1 || c.Seqs[0] != 1 || c.Detail["changes"] != 2 || c.Detail["incomplete_evidence"] == nil ||
			tc.unexpected == "" && len(unlogged) != 0 || tc.unexpected != "" && unlogged[tc.unexpected] != 1.0 {
			t.Fatal(tc, c)
		}
		if !cloudflareTokens(all, all[2:]).Passed {
			t.Fatal("partial batch moved into an unrelated later period")
		}
	}
}
