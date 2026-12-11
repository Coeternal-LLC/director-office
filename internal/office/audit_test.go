package office

import (
	"strings"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/internal/entry"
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
	intent, result, err := o.Audit("claude", auditor)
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
	// The next audit covers only what came after this one.
	intent2, _, err := o.Audit("claude", nil)
	if err != nil {
		t.Fatal(err)
	}
	period := intent2["input"].(map[string]any)["period"].(map[string]any)
	if period["after_seq"] != result["seq"] {
		t.Fatalf("period %v after %v", period, result["seq"])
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
