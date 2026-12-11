package approval

import (
	"fmt"

	"github.com/Coeternal-LLC/director-office/internal/entry"
)

// Operating parameters (charter 2.6, draft): the standing limits the Director sets on the
// manager. They are the proposal of the Director's latest decision that authorizes a proposal of
// kind ParametersKind; a later one replaces an earlier one entirely, and one listing no tools
// permits nothing. With none in force, nothing is permitted.
//
// The proposal holds a "tools" object: each key is a manager tool the manager may use, and its
// value is that tool's limits, an object the tool's own toolset reads (for example
// {"max_price_cents": 20000}). A tool not listed may not be used. The parameters only narrow what
// the office's code allows; no limit in them can widen a check in code.

// ParametersKind is the proposal kind that sets the operating parameters.
const ParametersKind = "operating_parameters"

// Parameters are the operating parameters in force.
type Parameters struct {
	Seq   int                       // the Director's decision that set them
	Tools map[string]map[string]any // tool name -> its limits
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
		return fmt.Errorf("no operating parameters are in force, so %s is not permitted (charter 2.6)", tool)
	}
	if _, permitted := p.Permits(tool); !permitted {
		return fmt.Errorf("the operating parameters set at seq %d do not permit %s (charter 2.6)", p.Seq, tool)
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
