package office

import (
	"fmt"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/approval"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

// A replacement suspends the delegation, including after a change of
// brief or tools. Only a new parameter edition can reopen it.
const ReviewQuestion = "Board review of one page for the manager in review_of. Other activity may remain. " +
	"Replacing the reviewed manager also suspends the current delegation, even when a different manager now serves. " +
	"The Director must approve new operating parameters before any manager may resume. Retaining a manager cannot lift a suspension. " +
	"An entry marked summary_only identifies the original by sequence and hash. Its full contents have not been presented. " +
	"Consider any omitted auditor findings. If evidence is insufficient, explain what is needed and defer without a decision. " +
	"Otherwise under the charter, start with `DECISION: retain` or `DECISION: replace`, then give reasons citing log sequence numbers."

const (
	reviewItems      = 64
	reviewBytes      = 32 << 10
	reviewAuditBytes = 8 << 10
)

// ID identifies this manager: a hash of its model, endpoint, parameters, brief and tools.
func (m *Manager) ID() (string, error) {
	text, err := m.brief()
	if err != nil {
		return "", err
	}
	return m.idForBrief(text)
}

func (m *Manager) idForBrief(text string) (string, error) {
	if m.Model == nil {
		return "", fmt.Errorf("manager model unavailable")
	}
	d := m.Model.Describe()
	return jcs.Hash(map[string]any{"model": d["model"], "base_url": d["base_url"], "params": d["params"],
		"brief": text, "tools": m.schemas()})
}

func boardContext(intent entry.Entry) map[string]any {
	in, _ := intent["input"].(map[string]any)
	req, _ := in["request"].(map[string]any)
	ctx, _ := req["context"].(map[string]any)
	return ctx
}

// Read the linked request from the same checked snapshot as the decision.
// Replacement deliberately applies even to older unidentified reviews,
// matching the Rust gateway. Such reviews cannot advance the page cursor.
func boardDecision(rows []entry.Entry, i int) (map[string]any, string) {
	e := rows[i]
	if e["kind"] != "result" || e["role"] != "director" || e["outcome"] != "success" {
		return nil, ""
	}
	ref, _ := e["refers_to"].(map[string]any)
	n, ok := entry.Int(ref["seq"])
	if !ok || n >= i || rows[n]["kind"] != "intent" || rows[n]["role"] != "director" {
		return nil, ""
	}
	rv, _ := boardContext(rows[n])["review_of"].(map[string]any)
	if rv == nil {
		return nil, ""
	}
	return rv, Decision(e)
}

func replacementSince(rows []entry.Entry, edition int) int {
	for i := len(rows) - 1; i > edition; i-- {
		if _, decision := boardDecision(rows, i); decision == "replace" {
			return i
		}
	}
	return -1
}

// Standing distinguishes the named manager's record from the suspension of
// the whole parameter edition, which applies even to a different identity.
type Standing struct {
	Replaced       bool
	SuspendedBySeq int // latest replacement suspending the current delegation, or -1
	ReviewSeq      int // most recent decision naming this manager, or -1
	Decision       string
}

func (o *Office) Standing(id string) Standing {
	rows, err := o.Store.CheckedAll()
	if err != nil {
		return Standing{Replaced: true, SuspendedBySeq: -1, ReviewSeq: -1, Decision: "unavailable"}
	}
	p, active, err := approval.InForce(rows)
	edition := -1
	if active && err == nil {
		edition = p.Seq
	}
	st := Standing{ReviewSeq: -1, SuspendedBySeq: replacementSince(rows, edition)}
	for i := range rows {
		rv, d := boardDecision(rows, i)
		if id != "" && rv["manager_id"] == id && (d == "retain" || d == "replace") {
			st.ReviewSeq, st.Decision = i, d
			if d == "replace" && i > edition {
				st.Replaced = true
			}
		}
	}
	return st
}

// managerTaskOf resolves a task, its tool calls and their results across
// review boundaries. Never substitute the currently configured manager.
func managerTaskOf(rows []entry.Entry, i int) (int, string) {
	e := rows[i]
	if e["kind"] == "result" {
		ref, _ := e["refers_to"].(map[string]any)
		n, ok := entry.Int(ref["seq"])
		if !ok || n >= i || ref["relation"] != "completes" || rows[n]["action"] != e["action"] {
			return 0, ""
		}
		i, e = n, rows[n]
	}
	if e["kind"] != "intent" || e["role"] != "manager" {
		return 0, ""
	}
	if strings.HasPrefix(entry.Str(e["action"]), managerToolPrefix) {
		in, _ := e["input"].(map[string]any)
		n, ok := entry.Int(in["task_seq"])
		if !ok || n >= i {
			return 0, ""
		}
		i, e = n, rows[n]
	}
	if e["kind"] != "intent" || e["role"] != "manager" || e["action"] != ManagerTaskAction {
		return 0, ""
	}
	in, _ := e["input"].(map[string]any)
	id := entry.Str(in["manager_id"])
	if len(id) > 128 || strings.TrimSpace(id) == "" {
		return 0, ""
	}
	return i, id
}

// Older reviews may have named a different manager or skipped a range.
// Preserve that history, but restart at the first unaccounted-for activity.
func reviewStart(rows []entry.Entry) int {
	from := 0
	for i, e := range rows {
		rv, d := boardDecision(rows, i)
		if d != "retain" && d != "replace" {
			continue
		}
		ref, _ := e["refers_to"].(map[string]any)
		n, _ := entry.Int(ref["seq"])
		start, ok := entry.Int(rv["from_seq"])
		to, valid := entry.Int(rv["to_seq"])
		id := entry.Str(rv["manager_id"])
		if !ok || !valid || start != from || to < from || to >= n || id == "" || rows[to]["role"] != "manager" ||
			ref["relation"] != "completes" || e["operation"] != "decide" || rows[n]["operation"] != "decide" {
			continue
		}
		activity, _ := boardContext(rows[n])["manager_activity"].([]any)
		for k := from; k <= to; k++ {
			if rows[k]["role"] != "manager" {
				continue
			}
			if _, owner := managerTaskOf(rows, k); owner != id || len(activity) == 0 {
				valid = false
				break
			}
			item, _ := activity[0].(map[string]any)
			if item["seq"] != float64(k) || item["summary_only"] == true && item["entry_sha256"] != rows[k]["entry_sha256"] {
				valid = false
				break
			}
			activity = activity[1:]
		}
		if valid && len(activity) == 0 {
			from = to + 1
		}
	}
	return from
}

// ReviewBacklog counts individual manager entries, not tasks or pages.
// next is the first unreviewed manager sequence, or -1 if none. A missing
// identity anywhere in the backlog is reported even if an earlier page
// can still be reviewed. The snapshot is read-only and never advances it.
func (o *Office) ReviewBacklog() (next, remaining int, err error) {
	rows, readErr := o.Store.CheckedAll()
	if readErr != nil {
		return -1, 0, fmt.Errorf("board review journal unavailable")
	}
	next = -1
	for i := reviewStart(rows); i < len(rows); i++ {
		if rows[i]["role"] != "manager" {
			continue
		}
		if next < 0 {
			next = i
		}
		remaining++
		if err == nil {
			if _, id := managerTaskOf(rows, i); id == "" {
				err = fmt.Errorf("cannot identify manager for activity at seq %d", i)
			}
		}
	}
	return next, remaining, err
}

func reviewItem(e entry.Entry) map[string]any {
	item := map[string]any{"seq": e["seq"], "entry_sha256": e["entry_sha256"], "kind": e["kind"], "action": e["action"], "outcome": e["outcome"],
		"time": e["time"], "amount": e["amount"]}
	if in, ok := e["input"].(map[string]any); ok {
		trimmed := map[string]any{}
		for k, v := range in {
			if k != "brief" && k != "tools" {
				trimmed[k] = v
			}
		}
		item["input"] = trimmed
	}
	if e["output"] != nil {
		item["output"] = e["output"]
	}
	return item
}

// Review asks about the oldest contiguous page for one manager. Failed and
// deferred reviews leave that page open. An oversized item receives its own
// explicitly labelled summary so a later entry can never silently skip it.
func (o *Office) Review(caller string) (intent, result entry.Entry, skipped string, err error) {
	o.boardMu.Lock()
	defer o.boardMu.Unlock()
	rows, err := o.Store.CheckedAll()
	if err != nil {
		return nil, nil, "", err
	}
	from := reviewStart(rows)
	to, used := -1, 2 // array brackets
	var id string
	var activity []any
	for i := from; i < len(rows); i++ {
		e := rows[i]
		if e["role"] != "manager" {
			continue
		}
		task, owner := managerTaskOf(rows, i)
		if id != "" && owner != id {
			break
		}
		if owner == "" {
			return nil, nil, "", fmt.Errorf("cannot identify manager for activity at seq %d", i)
		}
		id = owner
		item := reviewItem(e)
		raw, err := jcs.Encode(item)
		if err != nil {
			return nil, nil, "", err
		}
		if len(activity) > 0 {
			used++ // comma
		}
		oversized := used+len(raw) > reviewBytes
		if oversized {
			if len(activity) > 0 {
				break
			}
			if len(entry.Str(e["entry_sha256"])) != 64 {
				return nil, nil, "", fmt.Errorf("missing evidence at seq %d", i)
			}
			item = map[string]any{"summary_only": true, "activity_bytes": len(raw), "seq": i, "entry_sha256": e["entry_sha256"],
				"task_seq": task, "manager_id": owner, "kind": e["kind"], "operation": e["operation"], "outcome": e["outcome"]}
			if action := entry.Str(e["action"]); len(action) <= 128 {
				item["action"] = action
			}
		}
		activity = append(activity, item)
		to = i
		used += len(raw)
		if oversized || len(activity) == reviewItems {
			break
		}
	}
	if to < 0 {
		return nil, nil, "no manager activity since the last review", nil
	}
	rv := map[string]any{"from_seq": from, "to_seq": to, "manager_id": id}
	ctx := map[string]any{"review_of": rv, "manager_activity": activity, "reviewed_at": time.Now().UTC().Format(time.RFC3339)}
	findings := auditsSince(rows, from)
	used = 2
	for i, f := range findings {
		raw, err := jcs.Marshal(f)
		if err != nil {
			return nil, nil, "", err
		}
		used += len(raw) + 1
		if used > reviewAuditBytes {
			ctx["auditor_findings_omitted"] = len(findings) - i
			findings = findings[:i]
			break
		}
	}
	if len(findings) > 0 {
		ctx["auditor_findings"] = findings
	}
	intent, result, err = o.Decide(caller, map[string]any{"question": ReviewQuestion, "context": ctx})
	return intent, result, "", err
}

// Decision reads the DECISION line of a Director result.
func Decision(result entry.Entry) string {
	return approval.Decision(result)
}

// auditsSince lists the auditor's results from seq from on, for the board review: what the
// auditor concluded, and how many checks failed.
func auditsSince(all []entry.Entry, from int) []any {
	failed := map[int]any{}
	var out []any
	for _, e := range all[min(from, len(all)):] {
		if e["role"] != "auditor" || e["action"] != AuditAction {
			continue
		}
		seq, _ := entry.Int(e["seq"])
		if e["kind"] == "intent" {
			in, _ := e["input"].(map[string]any)
			failed[seq] = in["failed"]
			continue
		}
		r, _ := e["refers_to"].(map[string]any)
		iseq, _ := entry.Int(r["seq"])
		item := map[string]any{"seq": seq, "outcome": e["outcome"], "failed_checks": failed[iseq], "checks_seq": iseq}
		if out2, ok := e["output"].(map[string]any); ok {
			item["findings"], item["overall"] = out2["content"], out2["overall"]
		}
		out = append(out, item)
	}
	return out
}
