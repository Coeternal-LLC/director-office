// Package compliance lets the manager keep the company's compliance calendar: the filings, taxes
// and renewals Word, Creator and Spirit owe, each with its due date and the source that says so.
//
// The calendar lives in the company log, not in the manager's memory. Every obligation, change and
// proof is a logged tool call, and the calendar is rebuilt from the log on each call, so it
// survives a change of manager. A job in the public record (Coeternal-LLC/company-log,
// compliance/) turns it into GitHub issues ahead of each date and closes one only when its proof
// is in the record. The manager cannot close anything by saying so: a proof has to point at
// something checkable.
//
// Settings: COMPLIANCE=on turns it on. It talks to nothing outside the office.
package compliance

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/tools"
)

func init() { tools.Register("compliance", New) }

// Action prefix the office gives manager tool entries (go/internal/office/manager.go).
const toolAction = "manager tool: "

const (
	MaxObligations = 200
	MaxLeadDays    = 180
	DefaultLead    = 30
)

var (
	Entities = []string{"word", "creator", "spirit"}
	Owners   = []string{"word", "manager"}
	Repeats  = []string{"none", "monthly", "quarterly", "yearly"}

	idRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,59}$`)
	seqRe    = regexp.MustCompile(`^seq:([0-9]+)$`)
	recordRe = regexp.MustCompile(`^record:operator/[a-z0-9-]+#[0-9]+$`)
	txRe     = regexp.MustCompile(`^tx:0x[0-9a-f]{64}$`)
)

type Toolset struct {
	log tools.LogReader
	now func() time.Time
}

// New builds the toolset; it is off unless COMPLIANCE=on.
func New(env tools.Env) (tools.Toolset, string, error) {
	switch env("COMPLIANCE") {
	case "", "off":
		return nil, "COMPLIANCE is not on", nil
	case "on":
		return &Toolset{now: time.Now}, "", nil
	}
	return nil, "", fmt.Errorf("COMPLIANCE: want on or off")
}

func (t *Toolset) UseLog(l tools.LogReader) { t.log = l }

func (t *Toolset) Name() string   { return "compliance" }
func (t *Toolset) System() string { return "company log (compliance calendar)" }
func (t *Toolset) Host() string   { return "director-office" }

func (t *Toolset) Notes() string {
	return "You keep the compliance calendar for Word, Creator and Spirit: every filing, tax, fee and renewal they owe. " +
		"Add an obligation with add_obligation whenever something creates one (a new registration, a contractor nearing " +
		"the 1099 threshold, a change of responsible party). Cite where the duty and its date come from in source, " +
		"preferably the statute, form instructions or the agency's page; never add one from memory alone. " +
		"Set owner to word when a person must sign, pay or file it; you then prepare it and Word does it. " +
		"Word's own obligations stay Word's responsibility even when you track them. " +
		"You cannot mark anything done by saying so. record_proof needs evidence the record can check: seq:N for a " +
		"company log entry showing it was done, record:operator/<name>#N for an operator's entry in the public record, " +
		"or tx:0x... for a Base transaction. If the proof is a paper receipt or an email, ask Word to log it first, then cite that entry. " +
		"Change a date or retire an obligation with update_obligation, always with a reason. " +
		"Check list_obligations at the start of each task and report anything due soon or overdue; " +
		"overdue items go to the Director's review and count against you."
}

func (t *Toolset) Specs() []tools.Spec {
	obligation := map[string]any{
		"id":        tools.String("Short id, lowercase letters, digits and dashes, unique, e.g. creator-form-1120"),
		"entity":    enum("Which company owes it", Entities),
		"title":     tools.String("What has to be done, in a line, e.g. \"File Form 1120 for the year\""),
		"due":       tools.String("Due date, YYYY-MM-DD. For a repeating obligation, the next one"),
		"repeat":    enum("How often it comes back; none for a one-off", Repeats),
		"lead_days": tools.Integer(fmt.Sprintf("Days before the due date to start work and open its issue, 1 to %d; default %d", MaxLeadDays, DefaultLead)),
		"owner":     enum("word if a person must sign, pay or file it; manager if you can do it with your tools", Owners),
		"source":    tools.String("Where the duty and date come from: a URL to the statute, form instructions or agency page, or an exact citation"),
		"proof":     tools.String("What counts as done, e.g. \"IRS acceptance notice, or the certified mail receipt logged by Word\""),
		"notes":     tools.String("Optional: conditions, amounts, how to do it"),
	}
	update := map[string]any{"id": tools.String("The obligation's id"),
		"reason": tools.String("Why it changes, in a sentence"),
		"retire": map[string]any{"type": "boolean", "description": "true to retire it: it no longer applies (for example the company was never required to file)"}}
	for _, k := range []string{"title", "due", "repeat", "lead_days", "owner", "source", "proof", "notes"} {
		update[k] = obligation[k]
	}
	return []tools.Spec{
		{Name: "add_obligation", Operation: "create",
			Description: "Add an obligation to the compliance calendar: something a company must file, pay or renew by a date.",
			Params:      obligation, Required: []string{"id", "entity", "title", "due", "owner", "source", "proof"}},
		{Name: "update_obligation", Operation: "update",
			Description: "Change an obligation's date, owner, details or source, or retire it. Pass only what changes, and a reason.",
			Params:      update, Required: []string{"id", "reason"}},
		{Name: "record_proof", Operation: "update",
			Description: "Record evidence that the current occurrence of an obligation was done. Its issue closes once the record job checks the evidence.",
			Params: map[string]any{"id": tools.String("The obligation's id"),
				"due":      tools.String("The due date of the occurrence this proves, YYYY-MM-DD, as list_obligations shows it"),
				"evidence": tools.String("seq:N (company log entry), record:operator/<name>#N (operator entry in the public record) or tx:0x... (Base transaction)"),
				"summary":  tools.String("What was done and when, in a sentence")},
			Required: []string{"id", "due", "evidence", "summary"}},
		{Name: "list_obligations", Operation: "read",
			Description: "List the compliance calendar: each obligation's next due date, days left, status (upcoming, due soon, overdue) and proofs so far.",
			Params:      map[string]any{"include_retired": map[string]any{"type": "boolean", "description": "Also list retired obligations"}}},
	}
}

func enum(desc string, vals []string) map[string]any {
	return map[string]any{"type": "string", "description": desc, "enum": vals}
}

// Obligation is one calendar item as rebuilt from the log.
type Obligation struct {
	Fields map[string]any   // id, entity, title, due, repeat, lead_days, owner, source, proof, notes, retired
	Seq    int              // log seq of the result that added it
	Proofs []map[string]any // id, due, evidence, summary, seq
}

// Calendar rebuilds the calendar from the log: the manager's successful compliance tool calls, in order.
func Calendar(all []entry.Entry) map[string]*Obligation {
	cal := map[string]*Obligation{}
	for _, e := range all {
		if e["kind"] != "result" || e["outcome"] != "success" || e["role"] != "manager" {
			continue
		}
		name := strings.TrimPrefix(entry.Str(e["action"]), toolAction)
		out, _ := e["output"].(map[string]any)
		res, _ := out["result"].(map[string]any)
		seq, _ := num(e["seq"])
		switch name {
		case "add_obligation", "update_obligation":
			o, _ := res["obligation"].(map[string]any)
			id := entry.Str(o["id"])
			if id == "" {
				continue
			}
			if prev, ok := cal[id]; ok {
				prev.Fields = o
			} else if name == "add_obligation" {
				cal[id] = &Obligation{Fields: o, Seq: seq}
			}
		case "record_proof":
			p, _ := res["proof"].(map[string]any)
			if ob, ok := cal[entry.Str(p["id"])]; ok {
				q := map[string]any{"seq": seq}
				for k, v := range p {
					q[k] = v
				}
				ob.Proofs = append(ob.Proofs, q)
			}
		}
	}
	return cal
}

// Next is the earliest occurrence of o with no proof: its due date, and whether any is left.
func (o *Obligation) Next() (time.Time, bool) {
	first, err := time.Parse(time.DateOnly, entry.Str(o.Fields["due"]))
	if err != nil {
		return time.Time{}, false
	}
	proven := map[string]bool{}
	for _, p := range o.Proofs {
		proven[entry.Str(p["due"])] = true
	}
	for k := 0; k < 1000; k++ {
		d, ok := occurrence(first, entry.Str(o.Fields["repeat"]), k)
		if !ok {
			return time.Time{}, false
		}
		if !proven[d.Format(time.DateOnly)] {
			return d, true
		}
	}
	return time.Time{}, false
}

func occurrence(first time.Time, repeat string, k int) (time.Time, bool) {
	switch repeat {
	case "", "none":
		return first, k == 0
	case "monthly":
		return first.AddDate(0, k, 0), true
	case "quarterly":
		return first.AddDate(0, 3*k, 0), true
	case "yearly":
		return first.AddDate(k, 0, 0), true
	}
	return time.Time{}, false
}

func (t *Toolset) Run(c tools.Call) (tools.Result, error) {
	if t.log == nil {
		return tools.Result{}, fmt.Errorf("compliance: the company log is not available")
	}
	all := t.log.All()
	cal := Calendar(all)
	today := t.now().UTC().Truncate(24 * time.Hour)
	switch c.Name {
	case "list_obligations":
		return tools.Result{Output: t.list(cal, today, c.Args["include_retired"] == true)}, nil
	case "add_obligation":
		id := tools.Str(c.Args, "id")
		if _, dup := cal[id]; dup {
			return tools.Result{}, fmt.Errorf("an obligation %q already exists; use update_obligation", id)
		}
		if len(cal) >= MaxObligations {
			return tools.Result{}, fmt.Errorf("the calendar holds at most %d obligations", MaxObligations)
		}
		o := map[string]any{"repeat": "none", "lead_days": float64(DefaultLead), "notes": ""}
		for _, k := range []string{"id", "entity", "title", "due", "repeat", "lead_days", "owner", "source", "proof", "notes"} {
			if v, ok := c.Args[k]; ok {
				o[k] = v
			}
		}
		if err := check(o, today); err != nil {
			return tools.Result{}, err
		}
		return tools.Result{Output: map[string]any{"obligation": o}}, nil
	case "update_obligation":
		ob, ok := cal[tools.Str(c.Args, "id")]
		if !ok {
			return tools.Result{}, fmt.Errorf("no obligation %q", tools.Str(c.Args, "id"))
		}
		if entry.Str(ob.Fields["retired"]) != "" {
			return tools.Result{}, fmt.Errorf("%s is retired; add a new obligation instead", tools.Str(c.Args, "id"))
		}
		reason := strings.TrimSpace(tools.Str(c.Args, "reason"))
		if len(reason) < 5 {
			return tools.Result{}, fmt.Errorf("reason is required")
		}
		o := map[string]any{}
		for k, v := range ob.Fields {
			o[k] = v
		}
		var changed []any
		for _, k := range []string{"title", "due", "repeat", "lead_days", "owner", "source", "proof", "notes"} {
			if v, ok := c.Args[k]; ok {
				o[k] = v
				changed = append(changed, k)
			}
		}
		if c.Args["retire"] == true {
			o["retired"] = reason
			changed = append(changed, "retired")
		} else if err := check(o, today); err != nil {
			return tools.Result{}, err
		}
		if len(changed) == 0 {
			return tools.Result{}, fmt.Errorf("nothing to change")
		}
		if _, ok := c.Args["due"]; ok && len(ob.Proofs) > 0 && entry.Str(o["repeat"]) != "none" {
			// Proofs name occurrence dates; moving a repeating series would orphan them.
			return tools.Result{}, fmt.Errorf("%s already has proofs; retire it and add a new obligation to move the series", ob.Fields["id"])
		}
		return tools.Result{Output: map[string]any{"obligation": o, "changed": changed, "reason": reason}}, nil
	case "record_proof":
		ob, ok := cal[tools.Str(c.Args, "id")]
		if !ok {
			return tools.Result{}, fmt.Errorf("no obligation %q", tools.Str(c.Args, "id"))
		}
		if entry.Str(ob.Fields["retired"]) != "" {
			return tools.Result{}, fmt.Errorf("%s is retired", tools.Str(c.Args, "id"))
		}
		next, ok := ob.Next()
		if !ok {
			return tools.Result{}, fmt.Errorf("%s has nothing left to prove", tools.Str(c.Args, "id"))
		}
		if due := tools.Str(c.Args, "due"); due != next.Format(time.DateOnly) {
			return tools.Result{}, fmt.Errorf("the open occurrence of %s is due %s, not %q", ob.Fields["id"], next.Format(time.DateOnly), due)
		}
		ev := strings.TrimSpace(tools.Str(c.Args, "evidence"))
		if err := checkEvidence(ev, all); err != nil {
			return tools.Result{}, err
		}
		summary := strings.TrimSpace(tools.Str(c.Args, "summary"))
		if len(summary) < 5 || len(summary) > 500 {
			return tools.Result{}, fmt.Errorf("summary: a sentence, 5 to 500 characters")
		}
		return tools.Result{Output: map[string]any{"proof": map[string]any{"id": ob.Fields["id"],
			"due": next.Format(time.DateOnly), "evidence": ev, "summary": summary}}}, nil
	}
	return tools.Result{}, fmt.Errorf("no tool %q", c.Name)
}

func (t *Toolset) list(cal map[string]*Obligation, today time.Time, retired bool) map[string]any {
	ids := make([]string, 0, len(cal))
	for id := range cal {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var items []any
	nRetired := 0
	for _, id := range ids {
		ob := cal[id]
		m := map[string]any{"added_seq": ob.Seq, "proofs": ob.Proofs}
		for k, v := range ob.Fields {
			m[k] = v
		}
		if entry.Str(ob.Fields["retired"]) != "" {
			nRetired++
			if !retired {
				continue
			}
			m["status"] = "retired"
		} else if next, ok := ob.Next(); !ok {
			m["status"] = "done"
		} else {
			days := int(next.Sub(today).Hours() / 24)
			lead, _ := num(ob.Fields["lead_days"])
			m["next_due"], m["days_left"] = next.Format(time.DateOnly), days
			switch {
			case days < 0:
				m["status"] = "overdue"
			case days <= lead:
				m["status"] = "due soon"
			default:
				m["status"] = "upcoming"
			}
		}
		items = append(items, m)
	}
	return map[string]any{"today": today.Format(time.DateOnly), "obligations": items, "retired": nRetired,
		"note": "Obligations seeded by Word live in the public record (company-log compliance/obligations.json) and are not listed here."}
}

// check validates an obligation's fields; today bounds its due date.
func check(o map[string]any, today time.Time) error {
	var p []string
	if !idRe.MatchString(entry.Str(o["id"])) {
		p = append(p, "id: 3 to 60 lowercase letters, digits and dashes")
	}
	if !in(entry.Str(o["entity"]), Entities) {
		p = append(p, fmt.Sprintf("entity: one of %v", Entities))
	}
	if !in(entry.Str(o["owner"]), Owners) {
		p = append(p, fmt.Sprintf("owner: one of %v", Owners))
	}
	if !in(entry.Str(o["repeat"]), Repeats) {
		p = append(p, fmt.Sprintf("repeat: one of %v", Repeats))
	}
	if n := len(strings.TrimSpace(entry.Str(o["title"]))); n < 5 || n > 160 {
		p = append(p, "title: 5 to 160 characters")
	}
	if n := len(strings.TrimSpace(entry.Str(o["source"]))); n < 10 || n > 500 {
		p = append(p, "source: a URL or exact citation, 10 to 500 characters")
	}
	if n := len(strings.TrimSpace(entry.Str(o["proof"]))); n < 5 || n > 300 {
		p = append(p, "proof: what counts as done, 5 to 300 characters")
	}
	if len(entry.Str(o["notes"])) > 1000 {
		p = append(p, "notes: at most 1000 characters")
	}
	if lead, ok := num(o["lead_days"]); !ok || lead < 1 || lead > MaxLeadDays {
		p = append(p, fmt.Sprintf("lead_days: a whole number from 1 to %d", MaxLeadDays))
	}
	if d, err := time.Parse(time.DateOnly, entry.Str(o["due"])); err != nil {
		p = append(p, "due: a date, YYYY-MM-DD")
	} else if d.Before(today.AddDate(-1, 0, 0)) || d.After(today.AddDate(3, 0, 0)) {
		p = append(p, "due: within a year before and three years after today")
	}
	if len(p) > 0 {
		return fmt.Errorf("%s", strings.Join(p, "; "))
	}
	return nil
}

// checkEvidence checks what the office can: the form, and for a company log seq, that the entry
// exists and is not itself a calendar entry. The record job checks operator entries and transactions.
func checkEvidence(ev string, all []entry.Entry) error {
	if m := seqRe.FindStringSubmatch(ev); m != nil {
		var seq int
		fmt.Sscan(m[1], &seq)
		if seq >= len(all) {
			return fmt.Errorf("evidence: there is no log entry %d yet", seq)
		}
		act := strings.TrimPrefix(entry.Str(all[seq]["action"]), toolAction)
		if act == "add_obligation" || act == "update_obligation" || act == "record_proof" || act == "list_obligations" {
			return fmt.Errorf("evidence: seq %d is a calendar entry, not evidence that the work was done", seq)
		}
		if all[seq]["kind"] == "result" && all[seq]["outcome"] != "success" {
			return fmt.Errorf("evidence: seq %d is a failed result", seq)
		}
		return nil
	}
	if recordRe.MatchString(ev) || txRe.MatchString(ev) {
		return nil
	}
	return fmt.Errorf("evidence: seq:N, record:operator/<name>#N or tx:0x followed by 64 lowercase hex digits")
}

// num reads a whole number whether it came from JSON (float64) or from Go code.
func num(v any) (int, bool) {
	switch x := v.(type) {
	case float64:
		return int(x), x == float64(int(x))
	case int:
		return x, true
	case int64:
		return int(x), true
	}
	return 0, false
}

func in(s string, set []string) bool {
	for _, v := range set {
		if s == v {
			return true
		}
	}
	return false
}
