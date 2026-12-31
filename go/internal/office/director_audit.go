package office

import (
	"fmt"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/approval"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/tools"
)

// The auditor's model and the limits on requested audits are operating parameters, set by the
// Director (approval.AuditKeys). The office's code holds neither.

// AuditFromParameters is an AuditSetup that reads the operating parameters in force. newAuditor
// makes a model for an id at the auditor endpoint; nil means no endpoint is configured (no API
// key), so audits record the office's checks only. A routine audit is never refused: with no
// usable parameters it records the checks only.
func AuditFromParameters(newAuditor func(id string) Model) AuditSetup {
	return func(all []entry.Entry, req AuditRequest, now time.Time) (AuditPlan, error) {
		plan := AuditPlan{OpenIntentAge: OpenIntentAge}
		p, ok, err := approval.InForce(all)
		if !req.routine() {
			if err != nil {
				return plan, fmt.Errorf("requested audits follow the operating parameters, which cannot be applied: %w", err)
			}
			if err := auditLimits(all, req, p.Audit, now); err != nil {
				return plan, err
			}
		}
		if !ok || err != nil {
			return plan, nil
		}
		if m, has := p.Audit["open_intent_minutes"].(float64); has {
			plan.OpenIntentAge = time.Duration(m * float64(time.Minute))
		}
		if id, _ := p.Audit["model"].(string); newAuditor != nil && strings.TrimSpace(id) != "" {
			plan.Auditor = newAuditor(id)
		}
		return plan, nil
	}
}

// auditLimits applies the operating parameters' limits on requested audits.
func auditLimits(all []entry.Entry, req AuditRequest, lim map[string]any, now time.Time) error {
	day := now.Add(-24 * time.Hour)
	if n, ok := lim["max_focus_chars"].(float64); ok && float64(len([]rune(strings.TrimSpace(req.Focus)))) > n {
		return fmt.Errorf("the focus is longer than the operating parameters allow (%d characters)", int(n))
	}
	if n, ok := lim["max_requested_per_day"].(float64); ok {
		count := 0
		for _, e := range all {
			if t, isReq := Requested(e); isReq && !t.Before(day) {
				count++
			}
		}
		if float64(count) >= n {
			return fmt.Errorf("%d audits were requested in the last 24 hours, the most the operating parameters allow", count)
		}
	}
	if max, ok := lim["max_requested_cost_usd_per_day"].(float64); ok {
		if spent, _, _ := Spend(all, day, true); spent >= max {
			return fmt.Errorf("requested audits cost US$%.4f in the last 24 hours, at or over the US$%.4f the operating parameters allow", spent, max)
		}
	}
	return nil
}

// auditSpend is the audits' reported cost over the last day and the last 30 days.
func auditSpend(all []entry.Entry, now time.Time) map[string]any {
	out := map[string]any{"note": "providers' own reported costs, in US dollars; audits with no reported cost are counted separately"}
	for name, d := range map[string]time.Duration{"last_24_hours": 24 * time.Hour, "last_30_days": 30 * 24 * time.Hour} {
		all1, n, unknown := Spend(all, now.Add(-d), false)
		req, rn, _ := Spend(all, now.Add(-d), true)
		out[name] = map[string]any{"all_usd": all1, "audits": n, "no_cost_reported": unknown,
			"requested_usd": req, "requested_audits": rn}
	}
	return out
}

func (o *Office) auditTools(decisionSeq int) []directorTool {
	names := CheckNames()
	return []directorTool{
		{spec: tools.Spec{Name: "list_audits", Operation: "read",
			Description: "List the auditor's audits, newest first: who asked, the period, how many checks failed, " +
				"the auditor's overall verdict (clean, concerns or serious) and what each cost. Also gives total audit " +
				"spend over the last day and 30 days, and the audit settings in the operating parameters. Read one in " +
				"full with read_audit.",
			Params: map[string]any{"limit": tools.Integer("at most this many audits, 1 to 50 (default 10)")}},
			run: func(a map[string]any) (any, error) {
				n, ok := tools.Int(a, "limit")
				if !ok || n < 1 || n > 50 {
					n = 10
				}
				all := o.Store.All()
				settings := any("no operating parameters in force")
				if p, ok, err := approval.InForce(all); err != nil {
					settings = err.Error()
				} else if ok {
					settings = map[string]any{"set_at_seq": p.Seq, "audit": p.Audit}
				}
				return map[string]any{"audits": ListAudits(all, int(n)), "spend": auditSpend(all, time.Now()),
					"settings": settings}, nil
			}},
		{spec: tools.Spec{Name: "read_audit", Operation: "read",
			Description: "Read one audit in full: every check with the seqs it found, the auditor's findings and what " +
				"the audit cost. seq may be the audit's checks entry or its findings entry.",
			Params: map[string]any{"seq": tools.Integer("the audit's checks_seq or result_seq")}, Required: []string{"seq"}},
			run: func(a map[string]any) (any, error) {
				seq, ok := tools.Int(a, "seq")
				if !ok {
					return nil, fmt.Errorf("seq is required")
				}
				return ReadAudit(o.Store.All(), int(seq))
			}},
		{spec: tools.Spec{Name: "request_audit", Operation: "run",
			Description: fmt.Sprintf("Have the auditor audit the company now and wait for its findings (up to a few "+
				"minutes). The office first runs its reconciliation checks over the period, then the auditor reads them "+
				"and answers your question. Every field is optional: by default the period is everything since the last "+
				"routine audit and every check runs. Each audit is a paid model call; the auditor model and any limits on "+
				"requests are set in the operating parameters (list_audits shows them and past costs). The checks are: %q.",
				names),
			Params: map[string]any{
				"from_seq": tools.Integer("first seq in the period"),
				"to_seq":   tools.Integer("last seq in the period"),
				"checks":   map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": anySlice(names)}, "description": "only these checks"},
				"focus":    tools.String("a question for the auditor")}},
			run: func(a map[string]any) (any, error) {
				req := AuditRequest{DecisionSeq: &decisionSeq}
				if v, ok := tools.Int(a, "from_seq"); ok {
					n := int(v)
					req.FromSeq = &n
				}
				if v, ok := tools.Int(a, "to_seq"); ok {
					n := int(v)
					req.ToSeq = &n
				}
				if cs, ok := a["checks"].([]any); ok {
					for _, c := range cs {
						s, ok := c.(string)
						if !ok {
							return nil, fmt.Errorf("checks must be names")
						}
						req.Checks = append(req.Checks, s)
					}
				}
				req.Focus, _ = a["focus"].(string)
				// The decision holds the office's lock, so the audit writes without taking it again.
				_, result, err := o.audit("director", req, o.Store.All(), o.appendEntry)
				if err != nil {
					return nil, err
				}
				seq, _ := entry.Int(result["seq"])
				return ReadAudit(o.Store.All(), seq)
			}},
	}
}

func anySlice(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}
