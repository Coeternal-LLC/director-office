package office

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/store"
)

func reviewPage(t *testing.T, o *Office, decision string) (map[string]any, []any) {
	t.Helper()
	o.Model = &fakeModel{answers: []string{"DECISION: " + decision}}
	in, _, why, err := o.Review("test")
	if err != nil || why != "" {
		t.Fatal(err, why)
	}
	ctx := in["input"].(map[string]any)["request"].(map[string]any)["context"].(map[string]any)
	items := ctx["manager_activity"].([]any)
	if raw, err := jcs.Encode(items); err != nil || len(raw) > reviewBytes || len(items) > reviewItems {
		t.Fatal("oversized activity page", len(raw), err)
	}
	return ctx["review_of"].(map[string]any), items
}

func TestBoardReviewsRecordedIdentityAndRequiresNewDelegation(t *testing.T) {
	o, _, seen := newManagerOffice(t, []map[string]any{
		{"role": "assistant", "content": "original report"},
		{"role": "assistant", "content": "second report"},
		{"role": "assistant", "content": "new delegation"},
	})
	o.Signer = nil
	task := func(want string) {
		t.Helper()
		_, res, err := o.ManagerTask("test", "report", nil)
		if err != nil || res["outcome"] != want {
			t.Fatal(err, res["outcome"])
		}
	}
	a, _ := o.Manager.ID()
	task("success")
	if err := os.WriteFile(o.Manager.BriefPath, []byte("different manager"), 0600); err != nil {
		t.Fatal(err)
	}
	b, _ := o.Manager.ID()
	task("success")
	if o.Standing(b).SuspendedBySeq != -1 {
		t.Fatal("no replacement yet")
	}
	rv, items := reviewPage(t, o, "replace")
	first := o.Store.Len() - 1
	if o.Standing(a).SuspendedBySeq != first || o.Standing(b).SuspendedBySeq != first || o.Standing(b).ReviewSeq != -1 {
		t.Fatal("replacement must identify A and suspend B's delegation")
	}
	if rv["manager_id"] != a || rv["to_seq"] != 3.0 || len(items) != 2 || !o.Standing(a).Replaced || o.Standing(b).Replaced {
		t.Fatal("misattributed page", rv)
	}
	task("failure")
	if len(*seen) != 2 {
		t.Fatal("new ID reopened old authority")
	}
	m := o.Manager
	o.Manager = nil
	rv, items = reviewPage(t, o, "replace")
	if rv["manager_id"] != b || rv["from_seq"] != 4.0 || len(items) != 4 {
		t.Fatal("missing manager config changed attribution", rv)
	}
	latest := o.Store.Len() - 1
	o.Manager = m
	task("failure")
	reviewPage(t, o, "retain")
	if !o.Standing(b).Replaced || o.Standing(b).SuspendedBySeq != latest || o.Standing(a).SuspendedBySeq != latest {
		t.Fatal("retain reopened expired delegation")
	}
	task("failure")
	permitAll(t, o)
	task("success")
	if len(*seen) != 3 || o.Standing(b).Replaced || o.Standing(b).SuspendedBySeq != -1 {
		t.Fatal("redelegation not recognized")
	}
}

func TestBoardOversizedHistoryAndUnknownIdentity(t *testing.T) {
	o, _ := newOffice(t, nil)
	add := func(id, text string) {
		t.Helper()
		_, err := o.append(map[string]any{"kind": "intent", "role": "manager", "action": ManagerTaskAction, "operation": "run", "outcome": "pending",
			"input": map[string]any{"manager_id": id, "task": text}})
		if err != nil {
			t.Fatal(err)
		}
	}
	// Original activity alone exceeds the core's 8 MiB per-entry bound.
	const id = "assigned"
	for range 3 {
		add(id, strings.Repeat("a", 3<<20))
	}
	add(id, "last task")
	add("", "unidentified")
	if next, n, err := o.ReviewBacklog(); next != 0 || n != 5 || err == nil || !strings.Contains(err.Error(), "seq 4") {
		t.Fatal("hidden unknown row", next, n, err)
	}
	reviewPage(t, o, "defer")
	for i := range 4 {
		rv, items := reviewPage(t, o, "retain")
		if rv["from_seq"] != float64(i) || rv["to_seq"] != float64(i) || len(items) != 1 {
			t.Fatalf("page %d: %v", i, rv)
		}
		item := items[0].(map[string]any)
		if i < 3 && (item["summary_only"] != true || item["entry_sha256"] != o.Store.All()[i]["entry_sha256"] || item["manager_id"] != id || item["task_seq"] != float64(i)) {
			t.Fatal("summary without original identity")
		}
		if i == 3 && item["summary_only"] != nil {
			t.Fatal("omitted ordinary event")
		}
	}
	n := o.Store.Len()
	if next, count, err := o.ReviewBacklog(); next != 4 || count != 1 || err == nil {
		t.Fatal("unknown row disappeared", next, count, err)
	}
	if _, _, _, err := o.Review("test"); err == nil || o.Store.Len() != n {
		t.Fatal("unidentified range was closed")
	}
}

type boardJournal struct {
	rows  []entry.Entry
	fail  bool
	reads int
}

func (*boardJournal) Commit(entry.Entry) (entry.Entry, error) { panic("unexpected write") }
func (b *boardJournal) Read(from int) ([]entry.Entry, int, error) {
	b.reads++
	if b.fail {
		return nil, 0, errors.New("unavailable journal")
	}
	return b.rows[from:], len(b.rows), nil
}
func TestBoardSingleCheckedSnapshot(t *testing.T) {
	o, _ := newOffice(t, nil)
	edition := permit(t, o, map[string]any{"example": nil})
	seq := o.Store.Len()
	task, err := o.append(map[string]any{"kind": "intent", "role": "manager", "action": ManagerTaskAction, "operation": "run", "outcome": "pending",
		"input": map[string]any{"manager_id": "one", "operating_parameters": map[string]any{"in_force": true, "seq": edition}}})
	if err != nil {
		t.Fatal(err)
	}
	input := entry.Entry{"input": map[string]any{"parameters_seq": float64(edition)}}
	b := &boardJournal{rows: o.Store.All()}
	o.Store, err = store.FromCore(b)
	if err != nil {
		t.Fatal(err)
	}
	b.reads = 0
	if !o.managerDelegationCurrent(seq, input) || b.reads != 1 {
		t.Fatal("expected one snapshot", b.reads)
	}
	b.reads = 0
	if next, n, err := o.ReviewBacklog(); next != seq || n != 1 || err != nil || b.reads != 1 {
		t.Fatal("backlog should read one snapshot", next, n, err, b.reads)
	}
	b.fail = true
	if next, n, err := o.ReviewBacklog(); next != -1 || n != 0 || err == nil {
		t.Fatal("unavailable journal appeared caught up")
	}
	if o.Standing("one").SuspendedBySeq != -1 {
		t.Fatal("fabricated a suspension sequence")
	}
	if o.managerDelegationCurrent(seq, input) || o.Standing("one").Decision != "unavailable" {
		t.Fatal("standing failed open")
	}
	if _, _, _, err := o.Review("test"); err == nil {
		t.Fatal("missing journal treated as empty")
	}
	b.fail = false
	b.rows = append(b.rows,
		entry.Entry{"seq": float64(seq + 1), "role": "director", "kind": "intent", "input": map[string]any{"request": map[string]any{"context": map[string]any{"review_of": map[string]any{"manager_id_unknown": "historical", "to_seq": task["seq"]}}}}},
		entry.Entry{"seq": float64(seq + 2), "role": "director", "kind": "result", "outcome": "success", "refers_to": map[string]any{"seq": float64(seq + 1)}, "output": map[string]any{"content": "DECISION: replace"}})
	if o.managerDelegationCurrent(seq, input) || reviewStart(b.rows) != 0 {
		t.Fatal("unknown replacement must close delegation but leave cursor open")
	}
}

func TestBoardLinkedToolsAndOmittedEvidence(t *testing.T) {
	o, _ := newOffice(t, nil)
	add := func(kind, action string, in, ref map[string]any) {
		t.Helper()
		row := map[string]any{"operation": "run", "system": "test", "kind": kind, "role": "manager", "action": action, "outcome": "pending", "input": in}
		if ref != nil {
			row["refers_to"] = ref
			row["outcome"] = "success"
		}
		if _, err := o.append(row); err != nil {
			t.Fatal(err)
		}
	}
	add("intent", ManagerTaskAction, map[string]any{"manager_id": "first"}, nil)
	add("intent", managerToolPrefix+"example", map[string]any{"task_seq": 0, "text": strings.Repeat("b", reviewBytes)}, nil)
	add("result", managerToolPrefix+"example", nil, map[string]any{"seq": 1, "relation": "completes"})
	add("result", ManagerTaskAction, nil, map[string]any{"seq": 0, "relation": "completes"})
	for i, last := range []int{0, 1, 3} {
		if next, n, err := o.ReviewBacklog(); next != i || n != 4-i || err != nil {
			t.Fatal("pending page", next, n, err)
		}
		rv, items := reviewPage(t, o, "retain")
		if rv["to_seq"] != float64(last) || rv["manager_id"] != "first" || items[0].(map[string]any)["seq"] != float64(i) {
			t.Fatal(rv)
		}
	}
	if next, n, err := o.ReviewBacklog(); next != -1 || n != 0 || err != nil {
		t.Fatal("completed pages", next, n, err)
	}
	rows := o.Store.All()
	activity := boardContext(rows[6])["manager_activity"].([]any)
	activity[0].(map[string]any)["entry_sha256"] = strings.Repeat("f", 64)
	if reviewStart(rows) != 1 {
		t.Fatal("counted summary without matching evidence")
	}
}
