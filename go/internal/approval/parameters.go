package approval

import (
	"fmt"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
)

// Operating parameters are the standing limits the Director sets on the
// manager. They are the proposal of the Director's latest decision that authorizes a proposal of
// kind ParametersKind; a later one replaces an earlier one entirely, and one listing no tools
// permits nothing. With none in force, nothing is permitted.
//
// The proposal holds a "tools" object: each key is a manager tool the manager may use, and its
// value is that tool's limits, an object the tool's own toolset reads (for example
// {"max_price_cents": 20000}). A tool not listed may not be used. The parameters only narrow what
// the office's code allows; no limit in them can widen a check in code.
//
// The proposal may also hold a "manager" object: which model the manager runs on and its step
// limit (ManagerKeys). With no manager model in force, the manager cannot run.
//
// The proposal may also hold an "audit" object: which auditor model the office uses (its "model")
// and the limits on requested audits (see AuditKeys). With no "audit" object, or no model in it,
// audits record the office's checks only, and requested audits are unlimited.

// ParametersKind is the proposal kind that sets the operating parameters.
const ParametersKind = "operating_parameters"

// Parameters are the operating parameters in force.
type Parameters struct {
	Seq     int                       // the Director's decision that set them
	Tools   map[string]map[string]any // tool name -> its limits
	Audit   map[string]any            // the "audit" object; empty when the proposal has none
	Manager map[string]any            // the "manager" object; empty when the proposal has none
}

// ManagerKeys are the keys an operating parameters "manager" object may hold.
var ManagerKeys = map[string]string{
	"model":     "the manager model's id at the manager endpoint (OpenRouter), for example google/gemini-4-carbon; absent: the manager cannot run",
	"max_steps": "the most model calls one manager task may make; absent: 12",
}

// settings reads and checks one settings object of a parameters proposal: only known keys, "model"
// a string, everything else a non-negative number. A bad object makes the whole set malformed.
func settings(prop map[string]any, name string, keys map[string]string, seq int) (map[string]any, error) {
	out := map[string]any{}
	a, has := prop[name]
	if !has || a == nil {
		return out, nil
	}
	am, isObj := a.(map[string]any)
	if !isObj {
		return nil, fmt.Errorf("the operating parameters set at seq %d have a %s entry that is not an object, so they permit nothing", seq, name)
	}
	for k, v := range am {
		if _, known := keys[k]; !known {
			return nil, fmt.Errorf("the operating parameters set at seq %d have an unknown %s key %q, so they permit nothing", seq, name, k)
		}
		if k == "model" {
			if _, isStr := v.(string); !isStr {
				return nil, fmt.Errorf("the operating parameters set at seq %d give a %s model that is not a string, so they permit nothing", seq, name)
			}
		} else if n, isNum := v.(float64); !isNum || n < 0 {
			return nil, fmt.Errorf("the operating parameters set at seq %d give %s %s that is not a non-negative number, so they permit nothing", seq, name, k)
		}
		out[k] = v
	}
	return out, nil
}

// AuditKeys are the keys an operating parameters "audit" object may hold, with what each does.
var AuditKeys = map[string]string{
	"open_intent_minutes":            "minutes before a pending intent is overdue",
	"model":                          "the auditor model's id at the auditor endpoint (OpenRouter), for example openai/gpt-6.2-sol-20261117; absent: audits record the office's checks only",
	"max_requested_per_day":          "the most requested audits (any caller, the Director included) in any 24 hours; absent: no limit",
	"max_requested_cost_usd_per_day": "the most requested audits may cost in any 24 hours, by the providers' reported costs; a request is refused once this is reached; absent: no limit",
	"max_focus_chars":                "the longest question a requested audit may put to the auditor; absent: no limit",
}

// InForce returns the operating parameters in force: those of the latest Director decision that
// authorized an operating_parameters proposal. ok is false when there are none, and err says
// why the latest such decision cannot be applied (its proposal is malformed); either way nothing
// is permitted.
func InForce(all []entry.Entry) (p Parameters, ok bool, err error) {
	for i := len(all) - 1; i >= 0; i-- {
		e := all[i]
		if e["kind"] != "result" || e["role"] != "director" || e["operation"] != "decide" {
			continue
		}
		g, ferr := Find(all, i, ParametersKind)
		if ferr != nil {
			continue // not an authorized parameters decision
		}
		raw, isMap := g.Proposal["tools"].(map[string]any)
		if !isMap {
			return Parameters{Seq: i}, false, fmt.Errorf("the operating parameters set at seq %d have no tools object, so they permit nothing", i)
		}
		p = Parameters{Seq: i, Tools: map[string]map[string]any{}}
		if p.Audit, err = settings(g.Proposal, "audit", AuditKeys, i); err != nil {
			return Parameters{Seq: i}, false, err
		}
		if p.Manager, err = settings(g.Proposal, "manager", ManagerKeys, i); err != nil {
			return Parameters{Seq: i}, false, err
		}
		for name, v := range raw {
			lim, isObj := v.(map[string]any)
			if v != nil && !isObj {
				return Parameters{Seq: i}, false, fmt.Errorf("the operating parameters set at seq %d give %s limits that are not an object, so they permit nothing", i, name)
			}
			if lim == nil {
				lim = map[string]any{}
			}
			p.Tools[name] = lim
		}
		return p, true, nil
	}
	return Parameters{}, false, nil
}

// Permits returns the limits for a tool and whether the parameters permit it at all.
func (p Parameters) Permits(tool string) (map[string]any, bool) {
	lim, ok := p.Tools[tool]
	return lim, ok
}

// Refusal is why a tool may not be used under the parameters in force (ok, err from InForce).
func Refusal(p Parameters, ok bool, err error, tool string) error {
	switch {
	case err != nil:
		return err
	case !ok:
		return fmt.Errorf("no operating parameters are in force, so %s is not permitted", tool)
	}
	if _, permitted := p.Permits(tool); !permitted {
		return fmt.Errorf("the operating parameters set at seq %d do not permit %s", p.Seq, tool)
	}
	return nil
}

// Cents reads a whole, non-negative number of cents from a tool's limits.
func Cents(limits map[string]any, key string) (int64, error) {
	n, ok := limits[key].(float64)
	if !ok || n < 0 || n != float64(int64(n)) {
		return 0, fmt.Errorf("the operating parameters set no %s for this tool, so it cannot be used", key)
	}
	return int64(n), nil
}
