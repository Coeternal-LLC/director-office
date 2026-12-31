package limits

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/approval"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/tools"
)

type fakeLog struct{ entries []entry.Entry }

func (l *fakeLog) All() []entry.Entry { return l.entries }

// call runs a tool and logs its result the way the manager loop does.
func (l *fakeLog) call(ts *Limits, name string, args map[string]any, limits map[string]any) (tools.Result, error) {
	res, err := ts.Run(tools.Call{Name: name, Args: args, Limits: limits})
	e := entry.Entry{"kind": "result", "action": "manager tool: " + name, "outcome": "success", "seq": float64(len(l.entries))}
	if err != nil {
		e["outcome"] = "failure"
	} else {
		b, _ := json.Marshal(map[string]any{"result": res.Output})
		var out map[string]any
		json.Unmarshal(b, &out) // as the log stores it: numbers are float64
		e["output"] = out
	}
	l.entries = append(l.entries, e)
	return res, err
}

func TestLimits(t *testing.T) {
	if ts, why, _ := New(func(string) string { return "" }); ts != nil || why == "" {
		t.Fatal("off unless LIMITS=on")
	}
	t0, _, _ := New(func(k string) string { return map[string]string{"LIMITS": "on"}[k] })
	ts := t0.(*Limits)
	log := &fakeLog{}
	ts.UseLog(log)
	ceilings := map[string]any{approval.CardMaxPrice: 50000.0}
	log.entries = []entry.Entry{
		{"kind": "intent", "role": "director", "operation": "decide", "input": map[string]any{"request": map[string]any{"context": map[string]any{"proposal": map[string]any{"kind": "operating_parameters", "tools": map[string]any{"set_shop_limit": ceilings}}}}}},
		{"kind": "result", "role": "director", "operation": "decide", "outcome": "success", "refers_to": map[string]any{"seq": 0.0, "relation": "completes"}, "output": map[string]any{"content": "DECISION: authorize"}},
	}
	set := func(name string, cents float64, lim map[string]any) error {
		_, err := log.call(ts, approval.ShopLimitTool, map[string]any{"name": name, "cents": cents}, lim)
		return err
	}

	if _, _, ok := approval.ShopLimit(log.All(), approval.CardMaxPrice); ok {
		t.Fatal("nothing set yet")
	}
	for why, err := range map[string]error{
		"above the ceiling":        set(approval.CardMaxPrice, 50001, ceilings),
		"a name with no ceiling":   set(approval.CertificateMaxPrice, 100, ceilings),
		"no parameters":            set(approval.CardMaxPrice, 100, nil),
		"a negative value":         set(approval.CardMaxPrice, -1, ceilings),
		"a fraction":               set(approval.CardMaxPrice, 1.5, ceilings),
		"a ceiling that is a word": set(approval.CardMaxPrice, 100, map[string]any{approval.CardMaxPrice: "lots"}),
	} {
		if err == nil {
			t.Errorf("%s must be refused", why)
		}
	}
	if _, _, ok := approval.ShopLimit(log.All(), approval.CardMaxPrice); ok {
		t.Fatal("a refused call set a limit")
	}
	if err := set(approval.CardMaxPrice, 20000, ceilings); err != nil {
		t.Fatal(err)
	}
	if err := set(approval.CardMaxPrice, 50000, ceilings); err != nil {
		t.Fatal(err)
	}
	v, seq, ok := approval.ShopLimit(log.All(), approval.CardMaxPrice)
	if !ok || v != 50000 || seq != len(log.entries)-1 {
		t.Fatal(v, seq, ok)
	}
	if _, _, ok := approval.ShopLimit(log.All(), approval.CertificateMaxPrice); ok {
		t.Fatal("one limit's value must not answer for another")
	}
	r, err := log.call(ts, "read_shop_limits", map[string]any{}, nil)
	if err != nil || !strings.Contains(fmt.Sprint(r.Output), "50000") || !strings.Contains(fmt.Sprint(r.Output), "not set") {
		t.Fatal(r.Output, err)
	}
}
