package office

import (
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/model"
)

// The auditor. The office first reconciles the log against itself and against the vendor records
// it collected, deterministically, so every check is reproducible from the public record. Then
// the auditor model, an outside model from a different family than the manager, reads the
// results and writes findings for the Director. Both are logged with role "auditor": the intent
// holds the checks, the result the findings. The auditor reads public fields and commitments
// only; it needs no private file.

// AuditAction is the action of the auditor's intent and result entries.
const AuditAction = "audit"

// OpenIntentAge is how long an intent may wait for its result before the audit lists it, when the
// operating parameters set none (audit.open_intent_minutes).
const OpenIntentAge = time.Hour

// AuditQuestion is the auditor model's standing instruction; the checks follow it as JSON.
const AuditQuestion = "You are the auditor of a company run by AI agents. Below are the office's reconciliation checks " +
	"for the period since your last audit, computed from the company's public log and the vendor records the office " +
	"collected. For each check that did not pass, say what it most likely means, how serious it is " +
	"(info, concern or serious) and what the Director should ask or do, citing the log sequence numbers. Do not " +
	"invent facts the checks do not contain; say what you would need to know instead. Then give one line: " +
	"OVERALL: clean, concerns or serious."

// Check is one reconciliation: its name, whether it passed, and what it found.
type Check struct {
	Name   string         `json:"name"`
	Passed bool           `json:"passed"`
	Seqs   []int          `json:"seqs,omitempty"`
	Detail map[string]any `json:"detail,omitempty"`
}

func (c Check) asMap() map[string]any {
	m := map[string]any{"name": c.Name, "passed": c.Passed}
	if len(c.Seqs) > 0 {
		s := make([]any, len(c.Seqs))
		for i, v := range c.Seqs {
			s[i] = v
		}
		m["seqs"] = s
	}
	if c.Detail != nil {
		m["detail"] = c.Detail
	}
	return m
}

// lastAudit is the end of the continuously checked prefix. A successful
// routine audit covers all deterministic checks, even without a model.
// A requested or failed audit cannot advance it. Ignore gaps inherited
// from older cursors until a full routine audit covers them.
func lastAudit(all []entry.Entry) int {
	last := -1
	for i, e := range all {
		if e["kind"] != "result" || e["role"] != "auditor" || e["action"] != AuditAction || e["outcome"] != "success" {
			continue
		}
		r, _ := e["refers_to"].(map[string]any)
		is, ok := entry.Int(r["seq"])
		if !ok || is >= i || r["relation"] != "completes" {
			continue
		}
		intent := all[is]
		in, _ := intent["input"].(map[string]any)
		if intent["kind"] != "intent" || intent["role"] != "auditor" || intent["action"] != AuditAction || in["scope"] != "routine" {
			continue
		}
		period, _ := in["period"].(map[string]any)
		after, bound := entry.Int(period["after_seq"])
		to, ok := entry.Int(period["to_seq"])
		if ok && to < is && to > last && (period["after_seq"] == -1.0 || bound && after <= last) {
			last = to
		}
	}
	return last
}

func toolResult(e entry.Entry) map[string]any {
	out, _ := e["output"].(map[string]any)
	r, _ := out["result"].(map[string]any)
	return r
}

// Reconcile runs every check over entries after seq from (all of them for open intents).
func Reconcile(all []entry.Entry, from int, now time.Time) []Check {
	return ReconcileWith(all, from, now, OpenIntentAge)
}

// ReconcileWith is Reconcile with openAge as the open intents threshold.
func ReconcileWith(all []entry.Entry, from int, now time.Time, openAge time.Duration) []Check {
	var period []entry.Entry
	for _, e := range all {
		if s, _ := entry.Int(e["seq"]); s > from {
			period = append(period, e)
		}
	}
	open, unknown := effectChecks(all, now, openAge)
	return []Check{open, unknown,
		managerFailures(period),
		workspaceContinuity(period),
		vendorCollection(period),
		openRouterUsage(all, from),
		cloudflareTokens(all, period),
		sitesSpending(all, now),
		operationReceipts(all, now),
	}
}

// A completion answers whether there was a response. An unknown response
// remains outstanding across audit periods until its own receipt arrives.
func effectChecks(all []entry.Entry, now time.Time, openAge time.Duration) (Check, Check) {
	done := map[int]bool{}
	pending := map[int]int{} // intent -> unknown result
	unknown := Check{Name: "unresolved effects"}
	for i, e := range all {
		ref, _ := e["refers_to"].(map[string]any)
		s, ok := entry.Int(ref["seq"])
		if e["kind"] == "result" && e["outcome"] == "unknown" {
			if !ok || s >= i || ref["relation"] != "completes" {
				unknown.Seqs = append(unknown.Seqs, i)
			} else {
				pending[s] = i
			}
		}
		if !ok || s >= i {
			continue
		}
		if e["kind"] == "result" && ref["relation"] == "completes" {
			done[s] = true
		}
		var prior entry.Entry
		if n, ok := pending[s]; ok && n < i {
			prior = all[n]
		}
		if independentReceipt(all[s], prior, e) {
			done[s] = true
			delete(pending, s)
		}
	}
	for _, result := range pending {
		unknown.Seqs = append(unknown.Seqs, result)
	}
	sort.Ints(unknown.Seqs)
	unknown.Passed = len(unknown.Seqs) == 0
	open := Check{Name: "open intents", Passed: true}
	for _, e := range all {
		if e["kind"] != "intent" {
			continue
		}
		s, _ := entry.Int(e["seq"])
		t, err := time.Parse(time.RFC3339, entry.Str(e["time"]))
		if done[s] || err != nil || now.Sub(t) < openAge {
			continue
		}
		open.Passed = false
		open.Seqs = append(open.Seqs, s)
	}
	if !open.Passed {
		open.Detail = map[string]any{"meaning": "started without a result before the configured cutoff"}
	}
	return open, unknown
}

// Only recognized provider-specific evidence resolves an effect. A generic
// successful follower, a new grant or a later successful retry cannot.
func independentReceipt(intent, prior, e entry.Entry) bool {
	if intent["kind"] != "intent" || intent["role"] != "service" || e["role"] != "service" || e["system"] != intent["system"] {
		return false
	}
	ref, _ := e["refers_to"].(map[string]any)
	in, _ := intent["input"].(map[string]any)
	out, _ := e["output"].(map[string]any)
	digest := func(v any) bool { b, err := hex.DecodeString(entry.Str(v)); return err == nil && len(b) == 32 }
	switch intent["action"] {
	case "reserve":
		return intent["system"] == "operations" && e["kind"] == "attestation" && e["action"] == "receipt" && ref["relation"] == "follows" && e["outcome"] == "success" &&
			out["stage"] == "independent_receipt" && entry.Str(in["id"]) != "" && in["id"] == out["id"] && digest(out["receipt_sha256"]) && digest(out["proof_sha256"])
	case "gateway request":
		return intent["system"] == "gateway" && e["kind"] == "attestation" && e["action"] == "gateway receipt" && ref["relation"] == "completes" && e["outcome"] == "success" &&
			digest(in["operation_id"]) && in["operation_id"] == out["operation_id"] && digest(intent["entry_sha256"]) && out["intent_sha256"] == intent["entry_sha256"] && digest(out["receipt_sha256"])
	case CardOrderAction:
		return intent["system"] == cardSystem && e["kind"] == "result" && ref["relation"] == "follows" && entry.Str(in["order_id"]) != "" && out["order_id"] == in["order_id"] && entry.Str(out["session_id"]) != "" &&
			(e["action"] == CardPaidAction && e["outcome"] == "success" || e["action"] == CardClosedAction && e["outcome"] == "failure")
	case AnchorAction:
		old, _ := prior["output"].(map[string]any)
		return prior != nil && ref["relation"] == "follows" && old["tx_hash"] == out["tx_hash"] && confirmedAnchor(intent, e)
	}
	return false
}

// managerFailures: the manager's tool calls that failed, by tool. Informational unless frequent.
func managerFailures(period []entry.Entry) Check {
	c := Check{Name: "manager tool failures", Passed: true}
	by, total := map[string]any{}, 0
	for _, e := range period {
		if e["role"] != "manager" || e["kind"] != "result" || !strings.HasPrefix(entry.Str(e["action"]), managerToolPrefix) {
			continue
		}
		total++
		if e["outcome"] == "failure" || e["outcome"] == "unknown" {
			s, _ := entry.Int(e["seq"])
			c.Seqs = append(c.Seqs, s)
			t := strings.TrimPrefix(entry.Str(e["action"]), managerToolPrefix)
			n, _ := by[t].(float64)
			by[t] = n + 1
		}
	}
	c.Passed = len(c.Seqs)*4 <= total // more than a quarter failing is worth a look
	c.Detail = map[string]any{"tool_results": total, "failures": len(c.Seqs), "failures_by_tool": by}
	return c
}

// workspaceContinuity: the computer toolset's reports. A broken chain means the workspace changed
// between logged steps; timeouts, killed leftovers and interrupted steps are listed alongside.
func workspaceContinuity(period []entry.Entry) Check {
	c := Check{Name: "workspace continuity", Passed: true}
	var broken, timedOut, killed, interrupted, incomplete []any
	steps := 0
	for _, e := range period {
		if e["role"] != "manager" || e["kind"] != "result" {
			continue
		}
		a := entry.Str(e["action"])
		if a != managerToolPrefix+"run_command" && a != managerToolPrefix+"write_file" && a != managerToolPrefix+"reconcile_workspace" {
			continue
		}
		r := toolResult(e)
		if r == nil {
			continue
		}
		steps++
		s, _ := entry.Int(e["seq"])
		if ws, ok := r["workspace"].(map[string]any); ok && ws["continuity"] == false {
			broken = append(broken, s)
			c.Seqs = append(c.Seqs, s)
		}
		if r["egress_incomplete"] == true {
			incomplete = append(incomplete, s)
			c.Seqs = append(c.Seqs, s)
		}
		if r["timed_out"] == true {
			timedOut = append(timedOut, s)
		}
		if k, ok := r["killed"].([]any); ok && len(k) > 0 {
			killed = append(killed, s)
		}
		if r["interrupted"] == true {
			interrupted = append(interrupted, s)
			c.Seqs = append(c.Seqs, s)
		}
	}
	c.Passed = len(broken) == 0 && len(interrupted) == 0 && len(incomplete) == 0
	c.Detail = map[string]any{"steps": steps, "broken": nz(broken), "interrupted": nz(interrupted),
		"egress_incomplete": nz(incomplete), "timed_out": nz(timedOut), "left_processes": nz(killed)}
	return c
}

// vendorCollection: collection runs that failed. A gap in vendor records is a gap in the audit.
func vendorCollection(period []entry.Entry) Check {
	c := Check{Name: "vendor records collected", Passed: true}
	ran := map[string]any{}
	var org, unspecified, other []any
	for _, e := range period {
		a := entry.Str(e["action"])
		if e["kind"] != "attestation" || !strings.HasPrefix(a, CollectPrefix) {
			continue
		}
		src := strings.TrimPrefix(a, CollectPrefix)
		switch src {
		case "github", "openrouter", "phala", "cloudflare", "cloudflare-billing", "increase":
		default:
			src = "other"
		}
		n, _ := ran[src].(float64)
		ran[src] = n + 1
		s, _ := entry.Int(e["seq"])
		ev, _ := e["evidence"].(map[string]any)
		summary, _ := ev["summary"].(map[string]any)
		raw, present := ev["issues"]
		issues, recorded := raw.([]any)
		// Legacy GitHub rows could report success for a 403 or a full
		// first page. No status by itself says nothing about configuration.
		status, requested := summary["org_audit_log"]
		gap := src == "github" && requested && (status != "HTTP 200" || !recorded)
		failed := summary == nil || present && !recorded ||
			e["outcome"] != "success" && !(e["outcome"] == "unknown" && len(issues) > 0)
		for _, issue := range issues {
			if src == "github" && issue == "organization audit unavailable or first page only" {
				gap = true
			} else {
				failed = true
			}
		}
		if gap {
			org = append(org, s)
		} else if src == "github" && !requested {
			unspecified = append(unspecified, s)
		}
		if failed {
			other = append(other, s)
		}
		if gap || failed {
			c.Seqs = append(c.Seqs, s)
		}
	}
	c.Passed = len(c.Seqs) == 0
	c.Detail = map[string]any{"runs_by_source": ran, "failed": len(c.Seqs),
		"github_org_audit_gaps": nz(org), "github_org_audit_unspecified": nz(unspecified), "other_failures": nz(other)}
	if len(ran) == 0 {
		c.Detail["note"] = "no vendor records were collected in this period"
	}
	return c
}

// An incomplete generation collection can advance the provider cursor.
// Never compare a later single batch cost to growth across that gap.
func openRouterUsage(all []entry.Entry, from int) Check {
	c := Check{Name: "OpenRouter key usage explained", Passed: true}
	var prevUsage float64
	var havePrev, gap bool
	var gaps, incomplete []any
	for _, e := range all {
		if e["action"] != CollectPrefix+"openrouter" {
			continue
		}
		ev, _ := e["evidence"].(map[string]any)
		sum, _ := ev["summary"].(map[string]any)
		key, _ := sum["key"].(map[string]any)
		gen, _ := sum["generations"].(map[string]any)
		usage, ok := key["usage"].(float64)
		cost, priced := gen["total_cost"].(float64)
		pending, _ := gen["pending"].([]any)
		partial := e["outcome"] != "success" || !ok || !priced || len(pending) > 0
		s, _ := entry.Int(e["seq"])
		if s > from {
			if partial || gap {
				incomplete = append(incomplete, s)
				c.Seqs = append(c.Seqs, s)
			} else if extra := usage - prevUsage - cost; havePrev && extra > 0.01 {
				gaps = append(gaps, map[string]any{"seq": s, "usage_growth": round(usage - prevUsage), "logged_cost": round(cost),
					"unexplained": round(extra)})
				c.Seqs = append(c.Seqs, s)
			}
		}
		prevUsage, havePrev, gap = usage, !partial, partial
	}
	c.Passed = len(c.Seqs) == 0
	if !c.Passed {
		c.Detail = map[string]any{}
		if len(gaps) > 0 {
			c.Detail["unexplained_usage"] = gaps
		}
		if len(incomplete) > 0 {
			c.Detail["incomplete_evidence"] = incomplete
		}
	} else if !havePrev {
		c.Detail = map[string]any{"note": "no complete OpenRouter records yet"}
	}
	return c
}

// cloudflareTokens: changes in the Cloudflare audit log made by API tokens, against the Manager
// session tokens the computer toolset reported. A change by a token the log doesn't know about is
// a change nobody logged.
func cloudflareTokens(all, period []entry.Entry) Check {
	c := Check{Name: "Cloudflare changes attributed", Passed: true}
	known := map[string]bool{}
	for _, e := range all {
		if e["kind"] != "result" || e["role"] != "manager" || e["outcome"] != "success" {
			continue
		}
		switch e["action"] {
		case managerToolPrefix + "run_command", managerToolPrefix + "write_file", managerToolPrefix + "reconcile_workspace":
			t, _ := toolResult(e)["cloudflare_token"].(map[string]any)
			if id := entry.Str(t["id"]); id != "" {
				known[id] = true
			}
		}
	}
	unknown := map[string]any{}
	var incomplete []any
	changes := 0
	for _, e := range period {
		if e["action"] != CollectPrefix+"cloudflare" {
			continue
		}
		ev, _ := e["evidence"].(map[string]any)
		sum, _ := ev["summary"].(map[string]any)
		list, ok := sum["changes"].([]any)
		s, _ := entry.Int(e["seq"])
		// A partial batch can advance the vendor cursor. Account for every
		// returned change even when the complete interval is unproven.
		if e["outcome"] != "success" || !ok {
			incomplete = append(incomplete, s)
			c.Seqs = append(c.Seqs, s)
		}
		for _, ch := range list {
			m, _ := ch.(map[string]any)
			changes++
			id := entry.Str(m["actor_token_id"])
			if id == "" && m["actor_context"] == "dash" {
				continue // a person in the dashboard: the operator log's business
			}
			if !known[id] {
				key := id
				if key == "" {
					key = "(token id not reported)"
				}
				n, _ := unknown[key].(float64)
				unknown[key] = n + 1
				if len(c.Seqs) == 0 || c.Seqs[len(c.Seqs)-1] != s {
					c.Seqs = append(c.Seqs, s)
				}
			}
		}
	}
	c.Passed = len(unknown) == 0 && len(incomplete) == 0
	c.Detail = map[string]any{"changes": changes, "manager_tokens_known": len(known)}
	if len(incomplete) > 0 {
		c.Detail["incomplete_evidence"] = incomplete
	}
	if len(unknown) > 0 {
		c.Detail["changes_by_unlogged_tokens"] = unknown
	}
	return c
}

func nz(s []any) []any {
	if s == nil {
		return []any{}
	}
	return s
}

func round(f float64) float64 { return math.Round(f*1e6) / 1e6 }

// Audit reconciles the period since the last audit and, with an auditor model, asks it for
// findings. Without a model the checks alone are logged, as an attestation by the office.
func (o *Office) Audit(caller string, req AuditRequest) (intent, result entry.Entry, err error) {
	o.mu.Lock()
	all, err := o.Store.CheckedAll()
	o.mu.Unlock()
	if err != nil {
		return nil, nil, err
	}
	return o.audit(caller, req, all, o.append)
}

// audit runs one audit over all, writing with add: o.append from outside, or o.appendEntry from
// inside a Director decision, which already holds the office's lock.
func (o *Office) audit(caller string, req AuditRequest, all []entry.Entry,
	add func(map[string]any) (entry.Entry, error)) (intent, result entry.Entry, err error) {
	from, to, err := req.period(all)
	if err != nil {
		return nil, nil, err
	}
	plan := AuditPlan{Auditor: o.Auditor, OpenIntentAge: OpenIntentAge}
	if o.AuditSetup != nil {
		if plan, err = o.AuditSetup(all, req, time.Now()); err != nil {
			return nil, nil, err
		}
	}
	auditor := plan.Auditor
	var upto []entry.Entry
	for _, e := range all {
		if s, _ := entry.Int(e["seq"]); s <= to {
			upto = append(upto, e)
		}
	}
	checks, err := pick(ReconcileWith(upto, from, time.Now(), plan.OpenIntentAge), req.Checks)
	if err != nil {
		return nil, nil, err
	}
	sort.SliceStable(checks, func(i, j int) bool { return !checks[i].Passed && checks[j].Passed })
	list := make([]any, len(checks))
	failed := 0
	for i, c := range checks {
		list[i] = c.asMap()
		if !c.Passed {
			failed++
		}
	}
	input := map[string]any{"caller": caller, "period": map[string]any{"after_seq": from, "to_seq": to},
		"checks": list, "failed": failed, "scope": "routine"}
	if !req.routine() {
		input["scope"] = "requested"
		input["request"] = req.asMap()
	}
	plain, err := jcs.Plain(input) // the checks hold Go ints; entries hold JSON numbers
	if err != nil {
		return nil, nil, err
	}
	input = plain.(map[string]any)
	ref, err := jcs.Hash(input)
	if err != nil {
		return nil, nil, err
	}
	system, via := "office", ""
	if auditor != nil {
		d := auditor.Describe()
		system, via = entry.Str(d["model"]), hostOf(entry.Str(d["base_url"]))
	}
	common := map[string]any{"operation": "attest", "action": AuditAction, "role": "auditor", "system": system, "via": via}
	with := func(extra map[string]any) map[string]any {
		m := map[string]any{}
		for k, v := range common {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	if intent, err = add(with(map[string]any{"kind": "intent", "outcome": "pending", "input": input, "reference": ref})); err != nil {
		return nil, nil, err
	}
	seq, _ := entry.Int(intent["seq"])
	done := map[string]any{"seq": seq, "relation": "completes"}
	if auditor == nil {
		result, err = add(with(map[string]any{"kind": "result", "outcome": "success", "refers_to": done,
			"output": map[string]any{"findings": nil, "note": "no auditor model configured: checks only", "failed": failed}}))
		return intent, result, err
	}
	question, _ := jcs.Marshal(input)
	call, cerr := auditor.Complete([]map[string]any{
		{"role": "system", "content": AuditQuestion + req.focusNote()},
		{"role": "user", "content": string(question)},
	})
	outcome, output := "failure", any(nil)
	switch ce := cerr.(type) {
	case nil:
		out := model.ExtractOutput(call["response"])
		outcome = "success"
		if strings.TrimSpace(entry.Str(out["content"])) == "" {
			outcome, out["problem"] = "failure", "the auditor responded without findings"
		}
		out["overall"] = Overall(entry.Str(out["content"]))
		output = out
	case *model.CallError:
		call = ce.Call
		output = map[string]any{"error": "audit call failed"}
	default:
		call = model.Call{"error": "audit call failed"}
		output = map[string]any{"error": "audit call failed"}
	}
	result, err = add(with(map[string]any{"kind": "result", "outcome": outcome, "refers_to": done,
		"output": output, "model_call": call, "reference": call["response_id"]}))
	return intent, result, err
}

// Overall reads the auditor's OVERALL line: "clean", "concerns", "serious", or "" if missing.
func Overall(content string) string {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(strings.Trim(strings.TrimSpace(line), "*`"))
		if rest, ok := strings.CutPrefix(strings.ToUpper(line), "OVERALL:"); ok {
			v := strings.ToLower(strings.TrimSpace(strings.Trim(rest, "*` .")))
			switch v {
			case "clean", "concerns", "serious":
				return v
			}
			return fmt.Sprintf("unrecognized: %.40s", v)
		}
	}
	return ""
}
