package compliance

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/tools"
)

func envOf(m map[string]string) tools.Env { return func(k string) string { return m[k] } }

// fakeLog plays the office: each call becomes an intent and a result entry, round-tripped through
// JSON as the store does.
type fakeLog struct{ entries []entry.Entry }

func (l *fakeLog) All() []entry.Entry { return l.entries }

func (l *fakeLog) add(e map[string]any) {
	e["seq"] = len(l.entries)
	b, _ := json.Marshal(e)
	var back entry.Entry
	json.Unmarshal(b, &back)
	l.entries = append(l.entries, back)
}

func newTS(t *testing.T) (*Toolset, *fakeLog) {
	ts, why, err := New(envOf(map[string]string{"COMPLIANCE": "on"}))
	if err != nil || ts == nil {
		t.Fatal(why, err)
	}
	l := &fakeLog{}
	l.add(map[string]any{"kind": "intent", "action": "genesis"})
	c := ts.(*Toolset)
	c.UseLog(l)
	c.now = func() time.Time { return time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC) }
	return c, l
}

func run(t *testing.T, ts *Toolset, l *fakeLog, name string, args map[string]any) (map[string]any, error) {
	t.Helper()
	b, _ := json.Marshal(args)
	var a map[string]any
	json.Unmarshal(b, &a)
	l.add(map[string]any{"kind": "intent", "role": "manager", "action": toolAction + name})
	res, err := ts.Run(tools.Call{Name: name, Args: a, IdempotencyKey: "0123456789abcdef"})
	if err != nil {
		l.add(map[string]any{"kind": "result", "role": "manager", "action": toolAction + name, "outcome": "failure",
			"output": map[string]any{"error": err.Error()}})
		return nil, err
	}
	l.add(map[string]any{"kind": "result", "role": "manager", "action": toolAction + name, "outcome": "success",
		"output": map[string]any{"result": res.Output}})
	out, _ := res.Output.(map[string]any)
	return out, nil
}

func form1120() map[string]any {
	return map[string]any{"id": "creator-form-1120", "entity": "creator", "title": "File Form 1120 for the tax year",
		"due": "2027-04-15", "repeat": "yearly", "owner": "word",
		"source": "https://www.irs.gov/instructions/i1120", "proof": "IRS acknowledgment logged by Word"}
}

func TestSettings(t *testing.T) {
	if ts, why, err := New(envOf(nil)); ts != nil || err != nil || why == "" {
		t.Fatalf("off by default: %v %q %v", ts, why, err)
	}
	if _, _, err := New(envOf(map[string]string{"COMPLIANCE": "yes"})); err == nil {
		t.Fatal("bad setting accepted")
	}
	ts, _, _ := New(envOf(map[string]string{"COMPLIANCE": "on"}))
	if _, err := ts.Run(tools.Call{Name: "list_obligations"}); err == nil {
		t.Fatal("ran without the log")
	}
	for _, s := range ts.Specs() {
		if s.Operation != "read" && s.Operation != "create" && s.Operation != "update" {
			t.Fatalf("%s: operation %s", s.Name, s.Operation)
		}
	}
}

func TestAddListAndDuplicates(t *testing.T) {
	ts, l := newTS(t)
	if _, err := run(t, ts, l, "add_obligation", form1120()); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, ts, l, "add_obligation", form1120()); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("duplicate: %v", err)
	}
	bad := form1120()
	bad["id"], bad["entity"], bad["due"], bad["source"] = "Bad ID", "acme", "2031-01-01", "irs"
	_, err := run(t, ts, l, "add_obligation", bad)
	for _, want := range []string{"id:", "entity:", "due:", "source:"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("want %s refused: %v", want, err)
		}
	}
	out, _ := run(t, ts, l, "list_obligations", nil)
	items := out["obligations"].([]any)
	if len(items) != 1 {
		t.Fatalf("items: %v", items)
	}
	o := items[0].(map[string]any)
	if o["next_due"] != "2027-04-15" || o["status"] != "upcoming" || o["lead_days"] != float64(DefaultLead) {
		t.Fatalf("listed: %v", o)
	}
}

func TestProofAdvancesRepeating(t *testing.T) {
	ts, l := newTS(t)
	run(t, ts, l, "add_obligation", form1120())
	if _, err := run(t, ts, l, "record_proof", map[string]any{"id": "creator-form-1120", "due": "2028-04-15",
		"evidence": "record:operator/rachel#400", "summary": "Filed"}); err == nil {
		t.Fatal("proof for a later occurrence accepted")
	}
	if _, err := run(t, ts, l, "record_proof", map[string]any{"id": "creator-form-1120", "due": "2027-04-15",
		"evidence": "it's done", "summary": "Filed the return"}); err == nil {
		t.Fatal("uncheckable evidence accepted")
	}
	// The manager's own calendar entries are not evidence.
	if _, err := run(t, ts, l, "record_proof", map[string]any{"id": "creator-form-1120", "due": "2027-04-15",
		"evidence": "seq:2", "summary": "Filed the return"}); err == nil {
		t.Fatal("a calendar entry accepted as evidence")
	}
	l.add(map[string]any{"kind": "result", "role": "manager", "action": toolAction + "send_email", "outcome": "success"})
	ev := len(l.entries) - 1
	if _, err := run(t, ts, l, "record_proof", map[string]any{"id": "creator-form-1120", "due": "2027-04-15",
		"evidence": "seq:" + itoa(ev), "summary": "Return sent to the IRS"}); err != nil {
		t.Fatal(err)
	}
	ob := Calendar(l.entries)["creator-form-1120"]
	if next, _ := ob.Next(); next.Format(time.DateOnly) != "2028-04-15" {
		t.Fatalf("next: %v", next)
	}
	if _, err := run(t, ts, l, "update_obligation", map[string]any{"id": "creator-form-1120", "due": "2027-05-15",
		"reason": "Extension"}); err == nil {
		t.Fatal("moved a repeating series with proofs")
	}
}

func TestUpdateAndRetire(t *testing.T) {
	ts, l := newTS(t)
	o := form1120()
	o["id"], o["repeat"], o["due"] = "creator-form-8832", "none", "2027-02-17"
	run(t, ts, l, "add_obligation", o)
	if _, err := run(t, ts, l, "update_obligation", map[string]any{"id": "creator-form-8832", "lead_days": 45}); err == nil {
		t.Fatal("update without a reason")
	}
	if _, err := run(t, ts, l, "update_obligation", map[string]any{"id": "creator-form-8832", "lead_days": 45,
		"reason": "Mail takes time"}); err != nil {
		t.Fatal(err)
	}
	if got := Calendar(l.entries)["creator-form-8832"].Fields["lead_days"]; got != float64(45) {
		t.Fatalf("lead_days: %v", got)
	}
	if _, err := run(t, ts, l, "update_obligation", map[string]any{"id": "creator-form-8832", "retire": true,
		"reason": "Election filed another way"}); err != nil {
		t.Fatal(err)
	}
	out, _ := run(t, ts, l, "list_obligations", nil)
	if len(out["obligations"].([]any)) != 0 || out["retired"] != 1 {
		t.Fatalf("retired still listed: %v", out)
	}
	if _, err := run(t, ts, l, "update_obligation", map[string]any{"id": "creator-form-8832", "lead_days": 10,
		"reason": "Changed my mind"}); err == nil {
		t.Fatal("updated a retired obligation")
	}
}

func TestStatus(t *testing.T) {
	ts, l := newTS(t)
	o := form1120()
	o["id"], o["repeat"], o["due"], o["lead_days"] = "word-dc-report", "none", "2026-12-20", 30
	run(t, ts, l, "add_obligation", o)
	o["id"], o["due"] = "word-late", "2026-12-01"
	run(t, ts, l, "add_obligation", o)
	out, _ := run(t, ts, l, "list_obligations", nil)
	got := map[string]any{}
	for _, it := range out["obligations"].([]any) {
		m := it.(map[string]any)
		got[m["id"].(string)] = m["status"]
	}
	if got["word-dc-report"] != "due soon" || got["word-late"] != "overdue" {
		t.Fatalf("status: %v", got)
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }
