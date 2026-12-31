// Package compliance exposes the Office calendar through the normal manager
// loop. Rust reads the signed intent and is the only calendar evaluator.
package compliance

import (
	"errors"
	"github.com/Coeternal-LLC/director-office/go/internal/approval"
	"github.com/Coeternal-LLC/director-office/go/internal/core"

	"github.com/Coeternal-LLC/director-office/go/internal/tools"
)

func init() { tools.Register("compliance", New) }

type Toolset struct {
	evaluate func(string) (map[string]any, error)
}

func New(env tools.Env) (tools.Toolset, string, error) {
	switch env("COMPLIANCE") {
	case "", "off":
		return nil, "COMPLIANCE is not on", nil
	case "on":
		return &Toolset{}, "", nil
	default:
		return nil, "", errors.New("COMPLIANCE must be on or off")
	}
}

// UseCalendar is bound once at startup. It receives no arbitrary IPC access.
func (t *Toolset) UseCalendar(fn func(string) (map[string]any, error)) { t.evaluate = fn }

func (*Toolset) Name() string   { return "compliance" }
func (*Toolset) System() string { return "compliance calendar" }
func (*Toolset) Host() string   { return "director-office" }

func (*Toolset) Notes() string {
	return "Track public reminders for Word, Creator and Spirit in the signed Office log. Cite the source of each deadline. " +
		"Do not enter personal information or private evidence. Owner is a reminder label only. " +
		"Claims remain unverified and open for review. No calendar tool assigns work, files, pays or marks an obligation complete."
}

func (*Toolset) Specs() []tools.Spec {
	choice := func(description string, values ...string) map[string]any {
		return map[string]any{"type": "string", "description": description, "enum": values}
	}
	fields := map[string]any{
		"id":        tools.String("Unique ID, 3 to 60 lowercase letters, digits or dashes. Start with a letter or digit."),
		"entity":    choice("Company", "word", "creator", "spirit"),
		"title":     tools.String("What is due, 5 to 160 characters"),
		"due":       tools.String("First due date in YYYY-MM-DD, within one year past to three years ahead"),
		"repeat":    choice("Recurrence, default none", "none", "monthly", "quarterly", "yearly"),
		"lead_days": tools.Integer("Days of advance notice, 1 to 180, default 30"),
		"owner":     choice("Reminder label only", "word", "manager"),
		"source":    tools.String("Exact citation for the duty and date, 10 to 500 characters"),
		"proof":     tools.String("What an independent reviewer should verify, 5 to 300 characters"),
		"notes":     tools.String("Optional public context, up to 1000 characters"),
	}
	patch := map[string]any{"reason": tools.String("Explain the correction in at least five characters")}
	for k, v := range fields {
		if k != "entity" {
			patch[k] = v
		}
	}
	return []tools.Spec{
		{Name: "add_obligation", Operation: "create", Description: "Add one sourced reminder to the manager calendar.", Params: fields,
			Required: []string{"id", "entity", "title", "due", "owner", "source", "proof"}},
		{Name: "update_obligation", Operation: "update", Description: "Correct an existing reminder. Supply only changed fields and a reason.", Params: patch,
			Required: []string{"id", "reason"}},
		{Name: "claim_evidence", Operation: "update", Description: "Record an unverified claim for review. The deadline remains open.",
			Params: map[string]any{"id": fields["id"], "due": tools.String("Open occurrence in YYYY-MM-DD"),
				"evidence": tools.String("seq:N for an earlier successful result, record:operator/<name>#N or tx:0x followed by 64 lowercase hex digits"),
				"summary":  tools.String("What the reference is claimed to show, 5 to 500 characters")},
			Required: []string{"id", "due", "evidence", "summary"}},
		{Name: "list_obligations", Operation: "read", Description: "List manager reminders by next due date, UTC status and latest unverified claim.", Params: map[string]any{}},
	}
}

func (t *Toolset) Run(c tools.Call) (tools.Result, error) {
	if t.evaluate == nil || c.IdempotencyKey == "" || len(c.Limits) != 0 {
		return tools.Result{}, errors.New("calendar needs a signed manager intent and an unrestricted entry for this tool")
	}
	switch c.Name {
	case "add_obligation", "update_obligation", "claim_evidence", "list_obligations":
		out, err := t.evaluate(c.IdempotencyKey)
		if err != nil {
			if errors.Is(err, core.ErrDenied) {
				return tools.Result{}, errors.Join(approval.ErrNotDispatched, err)
			}
			return tools.Result{}, err
		}
		return tools.Result{Output: out}, nil
	default:
		return tools.Result{}, errors.Join(approval.ErrNotDispatched, errors.New("unsupported calendar tool"))
	}
}
