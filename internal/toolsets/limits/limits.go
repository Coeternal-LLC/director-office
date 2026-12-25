// Package limits lets the manager set the shops' limits, such as the most a card checkout may
// charge for one item, within the ceilings the Director's operating parameters give the
// set_shop_limit tool. Each change is the tool call's own log entry; the shops read the latest
// (internal/approval.ShopLimit).
//
// Settings: LIMITS=on.
package limits

import (
	"fmt"
	"sort"

	"github.com/Coeternal-LLC/director-office/internal/approval"
	"github.com/Coeternal-LLC/director-office/internal/tools"
)

func init() { tools.Register("limits", New) }

type Limits struct{ log tools.LogReader }

func New(env tools.Env) (tools.Toolset, string, error) {
	if env("LIMITS") != "on" {
		return nil, "LIMITS is not on", nil
	}
	return &Limits{}, "", nil
}

func (l *Limits) UseLog(r tools.LogReader) { l.log = r }
func (l *Limits) Name() string             { return "limits" }
func (l *Limits) System() string           { return "office" }
func (l *Limits) Host() string             { return "" }

func (l *Limits) Notes() string {
	return "The shops' limits are yours to set, each within the ceiling the Director's operating parameters give " +
		"set_shop_limit for that limit's name (" + approval.CardMaxPrice + ": the most a card checkout charges for one item; " +
		approval.CertificateMaxPrice + ": the most a certificate product may cost). A shop with no value set refuses to sell. " +
		"Read the current values and ceilings with read_shop_limits."
}

func (l *Limits) Specs() []tools.Spec {
	return []tools.Spec{
		{Name: approval.ShopLimitTool, Operation: "configure",
			Description: "Set one shop limit, in cents, at or below its ceiling in the operating parameters.",
			Limits: map[string]string{
				"<limit name>":               "the ceiling, in whole cents, for that shop limit. The tool refuses any value above it, and refuses to set any limit whose name has no ceiling here.",
				approval.CardMaxPrice:        "ceiling for the most a card checkout may charge for one item; checkout refuses while no value is set.",
				approval.CertificateMaxPrice: "ceiling for the most a certificate product may cost; no certificate product can be created while no value is set.",
			},
			Params: map[string]any{"name": tools.String("the limit's name, e.g. " + approval.CardMaxPrice),
				"cents": tools.Integer("the new value, in cents")},
			Required: []string{"name", "cents"}},
		{Name: "read_shop_limits", Operation: "read",
			Description: "The shop limits' current values.",
			Params:      map[string]any{}},
	}
}

// Facts is what the office can vouch for about a set_shop_limit call (tools.KnowsFacts).
func (l *Limits) Facts(c tools.Call) tools.Known {
	k := tools.Known{Amounts: map[string]int64{}}
	if n, ok := tools.Int(c.Args, "cents"); ok && n >= 0 {
		k.Amounts["new_limit"] = n
	}
	if n, err := approval.Cents(c.Limits, tools.Str(c.Args, "name")); err == nil {
		k.Amounts["highest_limit"] = n
	}
	return k
}

func (l *Limits) Run(c tools.Call) (tools.Result, error) {
	if l.log == nil {
		return tools.Result{}, fmt.Errorf("the company log is not available")
	}
	switch c.Name {
	case approval.ShopLimitTool:
		name := tools.Str(c.Args, "name")
		cents, ok := tools.Int(c.Args, "cents")
		if !ok || cents < 0 {
			return tools.Result{}, fmt.Errorf("cents must be a whole number, 0 or more")
		}
		ceiling, err := approval.Cents(c.Limits, name)
		if err != nil {
			return tools.Result{}, fmt.Errorf("the operating parameters give %s no ceiling for %q, so it cannot be set", approval.ShopLimitTool, name)
		}
		if cents > ceiling {
			return tools.Result{}, fmt.Errorf("%d cents is above the ceiling of %d the operating parameters give %s", cents, ceiling, name)
		}
		prev, _, had := approval.ShopLimit(l.log.All(), name)
		out := map[string]any{"name": name, "cents": cents, "ceiling": ceiling}
		if had {
			out["previous_cents"] = prev
		}
		return tools.Result{Output: out}, nil
	case "read_shop_limits":
		all := l.log.All()
		out := map[string]any{}
		names := []string{approval.CardMaxPrice, approval.CertificateMaxPrice}
		sort.Strings(names)
		for _, n := range names {
			if v, seq, ok := approval.ShopLimit(all, n); ok {
				out[n] = map[string]any{"cents": v, "set_at_seq": seq}
			} else {
				out[n] = "not set: that shop refuses to sell"
			}
		}
		return tools.Result{Output: out}, nil
	}
	return tools.Result{}, fmt.Errorf("no such tool %q", c.Name)
}
