package office

import (
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/internal/entry"
	"github.com/Coeternal-LLC/director-office/internal/jcs"
)

// The board: the Director periodically reviews the manager's record and retains or replaces it.
// A review only counts once the Director has actually decided, by a valid retain or replace act
// (see reviewForm). A failed, deferred, invalid or missing decision leaves the range open, so the
// next review covers it again. A "replace" decision stops the manager it names (by id) from taking
// tasks; changing the manager's model, settings, brief or tools makes a new manager with a new id.

// ReviewQuestion is what the Director is asked at each board review. How to answer is the
// decision form's business (reviewForm), so the question only points at it.
const ReviewQuestion = "Board review. Below is everything the manager has done since your last review, from the company log. " +
	"Under the charter, decide whether to retain or replace the manager. You may respond in prose. To act, call one " +
	"of the tools offered, citing the log sequence numbers it rests on."

// ReviewForm is the board review's decision form: retain, replace or defer. Cited sequence
// numbers must be manager entries in the reviewed range.
const ReviewForm = "board review"

func reviewForm(cited map[int]bool) *DecisionForm {
	seqs := map[string]any{"type": "array", "items": map[string]any{"type": "integer"},
		"description": "Log sequence numbers of the manager entries this decision rests on"}
	reasons := map[string]any{"type": "string", "description": "Why, in plain language, at most 2000 characters"}
	check := func(args map[string]any) []string {
		return append(checkText(args, "reasons", 2000), checkSeqs(args, "cited_seqs", cited)...)
	}
	return &DecisionForm{Name: ReviewForm, Acts: []Act{
		{Name: "retain_manager", Description: "Keep the current manager. It goes on doing the company's work until the next review.",
			Params: map[string]any{"reasons": reasons, "cited_seqs": seqs}, Required: []string{"reasons", "cited_seqs"}, Check: check},
		{Name: "replace_manager", Description: "Dismiss the current manager. The office stops giving it tasks at once; " +
			"it does no more work for the company until a different manager is appointed.",
			Params: map[string]any{"reasons": reasons, "cited_seqs": seqs}, Required: []string{"reasons", "cited_seqs"}, Check: check},
		{Name: "defer_review", Description: "Decide later. The manager keeps working, and this review stays open: " +
			"the next review covers this period again. Say what you would need to decide.",
			Params: map[string]any{"needs": map[string]any{"type": "string",
				"description": "What would let you decide, at most 2000 characters"}, "reasons": reasons},
			Required: []string{"needs", "reasons"}, Check: func(args map[string]any) []string {
				return append(checkText(args, "needs", 2000), checkText(args, "reasons", 2000)...)
			}},
	}}
}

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
		if form, modern := in["decision_form"]; modern && (form == nil || DecisionOf(res) == nil) {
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
	cited := map[int]bool{}
	to := -1
	for _, e := range all[min(from, len(all)):] {
		if e["role"] != "manager" {
			continue
		}
		seq, _ := entry.Int(e["seq"])
		to = seq
		cited[seq] = true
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
	if o.Manager != nil {
		id, err := o.Manager.ID()
		if err != nil {
			return nil, nil, "", err
		}
		rv["manager_id"] = id
	}
	intent, result, err = o.DecideForm(caller, map[string]any{"question": ReviewQuestion, "context": map[string]any{
		"review_of": rv, "manager_activity": activity, "reviewed_at": time.Now().UTC().Format(time.RFC3339)}},
		reviewForm(cited))
	return intent, result, "", err
}

// Decision is a board review result's decision: "retain" or "replace" for a valid
// retain_manager or replace_manager act, otherwise "" (deferred, invalid, missing, or not a
// review). Results from before decision forms carry no decision record; for those it reads the
// DECISION line of the answer, as reviews were then decided.
func Decision(result entry.Entry) string {
	if d := DecisionOf(result); d != nil {
		if d["form"] != ReviewForm {
			return ""
		}
		switch ValidAct(result) {
		case "retain_manager":
			return "retain"
		case "replace_manager":
			return "replace"
		}
		return ""
	}
	out, _ := result["output"].(map[string]any)
	for _, line := range strings.Split(entry.Str(out["content"]), "\n") {
		line = strings.TrimSpace(strings.Trim(strings.TrimSpace(line), "*`"))
		if rest, ok := strings.CutPrefix(line, "DECISION:"); ok {
			return strings.ToLower(strings.TrimSpace(strings.Trim(rest, "*` .")))
		}
	}
	return ""
}
