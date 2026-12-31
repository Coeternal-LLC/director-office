package office

import (
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

// The board: the Director periodically reviews the manager's record and retains or replaces it.
// A review only counts once the Director has actually decided; a failed or unparseable review
// leaves the range open, so the next review covers it again. A "replace" decision stops the
// manager it names (by id) from taking tasks; changing the manager's model, settings, brief or
// tools makes a new manager with a new id.

// ReviewQuestion is what the Director is asked at each board review.
const ReviewQuestion = "Board review. Below is everything the manager has done since your last review, from the company log. " +
	"Under the charter, do you retain or replace the manager? Start with `DECISION: retain` or `DECISION: replace`, " +
	"then give your reasons, citing log sequence numbers."

// ID identifies this manager: a hash of its model, endpoint, parameters, brief and tools.
func (m *Manager) ID() (string, error) {
	text, err := m.brief()
	if err != nil {
		return "", err
	}
	d := m.Model.Describe()
	return jcs.Hash(map[string]any{"model": d["model"], "base_url": d["base_url"], "params": d["params"],
		"brief": text, "tools": m.schemas()})
}

// review is one decided board review found in the log.
type review struct {
	intentSeq, resultSeq int
	toSeq                int
	managerID            string
	decision             string
}

// decidedReviews returns the reviews whose Director result succeeded with a retain or replace
// decision, oldest first.
func decidedReviews(all []entry.Entry) []review {
	results := map[int]entry.Entry{}
	for _, e := range all {
		if e["kind"] != "result" || e["role"] != "director" {
			continue
		}
		r, _ := e["refers_to"].(map[string]any)
		if s, ok := entry.Int(r["seq"]); ok {
			results[s] = e
		}
	}
	var out []review
	for _, e := range all {
		if e["kind"] != "intent" || e["role"] != "director" {
			continue
		}
		in, _ := e["input"].(map[string]any)
		req, _ := in["request"].(map[string]any)
		ctx, _ := req["context"].(map[string]any)
		rv, ok := ctx["review_of"].(map[string]any)
		if !ok {
			continue
		}
		seq, _ := entry.Int(e["seq"])
		res, ok := results[seq]
		if !ok || res["outcome"] != "success" {
			continue
		}
		d := Decision(res)
		if d != "retain" && d != "replace" {
			continue
		}
		to, _ := entry.Int(rv["to_seq"])
		rs, _ := entry.Int(res["seq"])
		out = append(out, review{intentSeq: seq, resultSeq: rs, toSeq: to, managerID: entry.Str(rv["manager_id"]), decision: d})
	}
	return out
}

// Standing is a manager's position with the board.
type Standing struct {
	Replaced  bool
	ReviewSeq int // result seq of the latest decided review of this manager, -1 if none
	Decision  string
}

// Standing reports the latest decided review of the manager with this id.
func (o *Office) Standing(id string) Standing {
	st := Standing{ReviewSeq: -1}
	for _, r := range decidedReviews(o.Store.All()) {
		if r.managerID == id {
			st = Standing{Replaced: r.decision == "replace", ReviewSeq: r.resultSeq, Decision: r.decision}
		}
	}
	return st
}

// Review asks the Director to retain or replace the manager, given the manager's activity since
// the last decided review. It skips (returning why) when there is nothing new.
func (o *Office) Review(caller string) (intent, result entry.Entry, skipped string, err error) {
	all := o.Store.All()
	from := 0
	if rs := decidedReviews(all); len(rs) > 0 {
		from = rs[len(rs)-1].toSeq + 1
	}
	var activity []any
	to := -1
	for _, e := range all[min(from, len(all)):] {
		if e["role"] != "manager" {
			continue
		}
		seq, _ := entry.Int(e["seq"])
		to = seq
		item := map[string]any{"seq": seq, "kind": e["kind"], "action": e["action"], "outcome": e["outcome"],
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
		activity = append(activity, item)
	}
	if len(activity) == 0 {
		return nil, nil, "no manager activity since the last review", nil
	}
	rv := map[string]any{"from_seq": from, "to_seq": to}
	if m, merr := o.CurrentManager(); merr == nil {
		id, err := m.ID()
		if err != nil {
			return nil, nil, "", err
		}
		rv["manager_id"] = id
	} else if o.Manager != nil {
		rv["manager_id_unknown"] = merr.Error()
	}
	ctx := map[string]any{"review_of": rv, "manager_activity": activity, "reviewed_at": time.Now().UTC().Format(time.RFC3339)}
	if f := auditsSince(all, from); len(f) > 0 {
		ctx["auditor_findings"] = f
	}
	intent, result, err = o.Decide(caller, map[string]any{"question": ReviewQuestion, "context": ctx})
	return intent, result, "", err
}

// Decision reads the DECISION line of a Director result.
func Decision(result entry.Entry) string {
	out, _ := result["output"].(map[string]any)
	for _, line := range strings.Split(entry.Str(out["content"]), "\n") {
		line = strings.TrimSpace(strings.Trim(strings.TrimSpace(line), "*`"))
		if rest, ok := strings.CutPrefix(line, "DECISION:"); ok {
			return strings.ToLower(strings.TrimSpace(strings.Trim(rest, "*` .")))
		}
	}
	return ""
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
