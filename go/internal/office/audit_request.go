package office

import (
	"fmt"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
)

// Audits on request: the Director (or a named caller) can choose an audit's period, its checks and
// a question for the auditor, and can list and read past audits at any time. A routine audit (the
// zero AuditRequest) covers everything since the last routine audit with every check.

// AuditRequest narrows one audit. Nil or empty fields keep the routine default.
type AuditRequest struct {
	FromSeq     *int     // first seq in the period; default: just after the last routine audit
	ToSeq       *int     // last seq in the period; default: the latest entry
	Checks      []string // only these checks, by name; default: every check
	Focus       string   // a question for the auditor, answered alongside the checks
	DecisionSeq *int     // the Director decision that asked for this audit
}

func (r AuditRequest) routine() bool {
	return r.FromSeq == nil && r.ToSeq == nil && len(r.Checks) == 0 && strings.TrimSpace(r.Focus) == "" && r.DecisionSeq == nil
}

func (r AuditRequest) asMap() map[string]any {
	m := map[string]any{}
	if r.FromSeq != nil {
		m["from_seq"] = *r.FromSeq
	}
	if r.ToSeq != nil {
		m["to_seq"] = *r.ToSeq
	}
	if len(r.Checks) > 0 {
		cs := make([]any, len(r.Checks))
		for i, c := range r.Checks {
			cs[i] = c
		}
		m["checks"] = cs
	}
	if f := strings.TrimSpace(r.Focus); f != "" {
		m["focus"] = f
	}
	if r.DecisionSeq != nil {
		m["decision_seq"] = *r.DecisionSeq
	}
	return m
}

func (r AuditRequest) focusNote() string {
	f := strings.TrimSpace(r.Focus)
	if f == "" {
		return ""
	}
	return "\n\nThis audit was requested with a question, given as request.focus in the input. Answer it as well, " +
		"from the checks and the period they cover; if they cannot answer it, say what would."
}

// period resolves the request's period to (after_seq, to_seq) against the log.
func (r AuditRequest) period(all []entry.Entry) (int, int, error) {
	latest := -1
	if len(all) > 0 {
		latest, _ = entry.Int(all[len(all)-1]["seq"])
	}
	from, to := lastAudit(all), latest
	if r.FromSeq != nil {
		if *r.FromSeq < 0 || *r.FromSeq > latest {
			return 0, 0, fmt.Errorf("from_seq %d is outside the log (0 to %d)", *r.FromSeq, latest)
		}
		from = *r.FromSeq - 1
	}
	if r.ToSeq != nil {
		if *r.ToSeq < 0 || *r.ToSeq > latest {
			return 0, 0, fmt.Errorf("to_seq %d is outside the log (0 to %d)", *r.ToSeq, latest)
		}
		to = *r.ToSeq
	}
	if (r.FromSeq != nil || r.ToSeq != nil) && to <= from {
		return 0, 0, fmt.Errorf("the period is empty: after seq %d up to seq %d", from, to)
	}
	return from, to, nil
}

// AuditPlan is how one audit runs: its auditor model (nil: the office's checks only) and the open
// intents threshold.
type AuditPlan struct {
	Auditor       Model
	OpenIntentAge time.Duration
}

// AuditSetup decides, from the log, how an audit runs (AuditPlan) and whether a requested audit may
// run at all. The office's code holds no auditor choice
// and no limits of its own: they come from outside the code (the Director's operating
// parameters). It should never refuse a routine audit.
type AuditSetup func(all []entry.Entry, req AuditRequest, now time.Time) (AuditPlan, error)

// Requested reports whether an audit's intent was a requested audit, and when it ran.
func Requested(e entry.Entry) (time.Time, bool) {
	if e["role"] != "auditor" || e["action"] != AuditAction || e["kind"] != "intent" {
		return time.Time{}, false
	}
	in, _ := e["input"].(map[string]any)
	if in["scope"] != "requested" {
		return time.Time{}, false
	}
	t, err := time.Parse("2006-01-02T15:04:05.000-07:00", entry.Str(e["time"]))
	return t, err == nil
}

// Cost is what an audit's model call cost, in US dollars, as the provider reported it in the
// response (OpenRouter's usage.cost), with the tokens used. ok is false when the result carries no
// reported cost: an audit without an auditor model, a failed call, or a provider that reports none.
func Cost(result entry.Entry) (usd float64, tokens map[string]any, ok bool) {
	mc, _ := result["model_call"].(map[string]any)
	resp, _ := mc["response"].(map[string]any)
	u, _ := resp["usage"].(map[string]any)
	if u == nil {
		return 0, nil, false
	}
	tokens = map[string]any{}
	for _, k := range []string{"prompt_tokens", "completion_tokens", "total_tokens"} {
		if v, has := u[k]; has {
			tokens[k] = v
		}
	}
	if d, _ := u["completion_tokens_details"].(map[string]any); d != nil {
		if v, has := d["reasoning_tokens"]; has {
			tokens["reasoning_tokens"] = v
		}
	}
	usd, ok = u["cost"].(float64)
	return usd, tokens, ok
}

func costFields(m map[string]any, result entry.Entry) {
	if result == nil {
		return
	}
	if usd, tokens, ok := Cost(result); ok {
		m["cost_usd"] = usd
		m["tokens"] = tokens
	} else {
		m["cost_usd"] = "not reported"
		if tokens != nil {
			m["tokens"] = tokens
		}
	}
}

// Spend sums the reported cost of audits whose results are dated at or after since; requestedOnly
// limits it to requested audits. unknown counts audits that called a model but report no cost.
func Spend(all []entry.Entry, since time.Time, requestedOnly bool) (usd float64, count, unknown int) {
	requested := map[int]bool{}
	for _, e := range all {
		if e["role"] != "auditor" || e["action"] != AuditAction {
			continue
		}
		seq, _ := entry.Int(e["seq"])
		if e["kind"] == "intent" {
			_, requested[seq] = Requested(e)
			continue
		}
		r, _ := e["refers_to"].(map[string]any)
		iseq, _ := entry.Int(r["seq"])
		if requestedOnly && !requested[iseq] {
			continue
		}
		t, err := time.Parse("2006-01-02T15:04:05.000-07:00", entry.Str(e["time"]))
		if err != nil || t.Before(since) {
			continue
		}
		count++
		if c, _, ok := Cost(e); ok {
			usd += c
		} else if e["model_call"] != nil {
			unknown++
		}
	}
	return usd, count, unknown
}

// CheckNames are the names of the office's reconciliation checks, in order.
func CheckNames() []string {
	var names []string
	for _, c := range Reconcile(nil, -1, time.Now()) {
		names = append(names, c.Name)
	}
	return names
}

// pick keeps the checks named, in the office's order; an unknown name is an error.
func pick(checks []Check, names []string) ([]Check, error) {
	if len(names) == 0 {
		return checks, nil
	}
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	var out []Check
	for _, c := range checks {
		if want[c.Name] {
			out = append(out, c)
			delete(want, c.Name)
		}
	}
	if len(want) > 0 {
		var unknown []string
		for n := range want {
			unknown = append(unknown, n)
		}
		return nil, fmt.Errorf("unknown checks %q; the checks are %q", unknown, CheckNames())
	}
	return out, nil
}

// ListAudits briefs the newest audits first: who asked, the period, how many checks failed, the
// auditor's overall verdict.
func ListAudits(all []entry.Entry, limit int) []any {
	intents := map[int]entry.Entry{}
	var out []any
	for _, e := range all {
		if e["role"] != "auditor" || e["action"] != AuditAction {
			continue
		}
		seq, _ := entry.Int(e["seq"])
		if e["kind"] == "intent" {
			intents[seq] = e
			continue
		}
		r, _ := e["refers_to"].(map[string]any)
		iseq, _ := entry.Int(r["seq"])
		in, _ := intents[iseq]["input"].(map[string]any)
		item := map[string]any{"checks_seq": iseq, "result_seq": seq, "time": e["time"], "outcome": e["outcome"],
			"caller": in["caller"], "scope": in["scope"], "period": in["period"], "failed_checks": in["failed"]}
		if req, ok := in["request"].(map[string]any); ok {
			item["request"] = req
		}
		if o, ok := e["output"].(map[string]any); ok {
			item["overall"] = o["overall"]
		}
		costFields(item, e)
		out = append(out, item)
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// ReadAudit is one audit in full: its checks and the auditor's findings. seq may be either the
// checks (intent) or the findings (result).
func ReadAudit(all []entry.Entry, seq int) (map[string]any, error) {
	var intent, result entry.Entry
	for _, e := range all {
		if e["role"] != "auditor" || e["action"] != AuditAction {
			continue
		}
		s, _ := entry.Int(e["seq"])
		r, _ := e["refers_to"].(map[string]any)
		rs, _ := entry.Int(r["seq"])
		switch {
		case e["kind"] == "intent" && s == seq:
			intent = e
		case e["kind"] == "result" && (s == seq || (r != nil && rs == seq)):
			result = e
			if intent == nil {
				seq = rs
				for _, x := range all {
					if xs, _ := entry.Int(x["seq"]); xs == rs && x["kind"] == "intent" {
						intent = x
					}
				}
			}
		}
	}
	if intent == nil {
		return nil, fmt.Errorf("seq %d is not an audit", seq)
	}
	in, _ := intent["input"].(map[string]any)
	out := map[string]any{"checks_seq": intent["seq"], "time": intent["time"], "caller": in["caller"],
		"scope": in["scope"], "period": in["period"], "failed_checks": in["failed"], "checks": in["checks"]}
	if req, ok := in["request"].(map[string]any); ok {
		out["request"] = req
	}
	if result == nil {
		out["findings"] = map[string]any{"pending": "no result yet"}
		return out, nil
	}
	out["result_seq"], out["outcome"] = result["seq"], result["outcome"]
	costFields(out, result)
	if o, ok := result["output"].(map[string]any); ok {
		out["overall"] = o["overall"]
		if c, ok := o["content"]; ok {
			out["findings"] = c
		} else {
			out["findings"] = o
		}
	}
	return out, nil
}
