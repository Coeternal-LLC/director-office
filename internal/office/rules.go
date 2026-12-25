package office

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/Coeternal-LLC/director-office/internal/entry"
	"github.com/Coeternal-LLC/director-office/internal/rules"
	"github.com/Coeternal-LLC/director-office/internal/tools"
)

// The office's rules at work (internal/rules). At each manager tool call that changes something, the office
// asks the rules in force and writes what they say into the call's intent, under input.rules_check. The answer
// changes nothing: the tool runs or is refused by the checks in code. The audit then compares the two
// (rulesAgainstCode).

// rulesCheck is what the rules in force say of one call, for its log entry; nil when none are in force. Being
// asked must never cost the manager its call, so a fault here is recorded and goes no further.
func rulesCheck(all []entry.Entry, ts tools.Toolset, c tools.Call, office map[string]bool) (out map[string]any) {
	defer func() {
		if r := recover(); r != nil {
			out = map[string]any{"answer": "error", "problem": fmt.Sprintf("asking the rules failed: %v", r)}
		}
	}()
	set, err := rules.InForce(all)
	if set == nil && err == nil {
		return nil
	}
	if err != nil {
		return map[string]any{"answer": "error", "problem": err.Error()}
	}
	out = map[string]any{"rules_seq": set.Seq}
	if _, ok := set.File.Tools[c.Name]; !ok {
		out["answer"] = "not covered"
		return out
	}
	known := tools.Known{}
	if k, ok := ts.(tools.KnowsFacts); ok {
		known = k.Facts(c)
	}
	// Only what these rules ask for: the reader takes any other name for a fault.
	facts, amounts := map[string]bool{}, map[string]int64{}
	for name := range set.File.Facts {
		if v, ok := office[name]; ok { // what the office itself knows goes before a toolset's word
			facts[name] = v
		} else if v, ok := known.Facts[name]; ok {
			facts[name] = v
		}
	}
	for name := range set.File.Amounts {
		if v, ok := known.Amounts[name]; ok {
			amounts[name] = v
		}
	}
	out["facts"], out["amounts"] = facts, amounts
	v, err := set.File.Check(c.Name, facts, amounts)
	if err != nil {
		out["answer"], out["problem"] = "error", err.Error()
		return out
	}
	out["answer"], out["because"] = v.Answer.String(), v.Because
	return out
}

// rulesAgainstCode compares what the rules said of each call with what came of it. A call that went through
// against the rules fails the check: either the rules or the code is wrong. A call that the rules allowed and
// that failed is only listed, since a tool can also fail for reasons no rule speaks of.
func rulesAgainstCode(all, period []entry.Entry) Check {
	c := Check{Name: "rules against code", Passed: true}
	asked, uncovered := 0, map[string]bool{}
	var against, allowed, faults []any
	for _, e := range period {
		if e["role"] != "manager" || e["kind"] != "result" || !strings.HasPrefix(entry.Str(e["action"]), managerToolPrefix) {
			continue
		}
		ref, _ := e["refers_to"].(map[string]any)
		is, ok := entry.Int(ref["seq"])
		if !ok || is < 0 || is >= len(all) {
			continue
		}
		in, _ := all[is]["input"].(map[string]any)
		rc, ok := in["rules_check"].(map[string]any)
		if !ok {
			continue
		}
		asked++
		tool := strings.TrimPrefix(entry.Str(e["action"]), managerToolPrefix)
		row := map[string]any{"seq": is, "tool": tool, "rules_seq": rc["rules_seq"], "rules": rc["answer"], "because": rc["because"]}
		worked := e["outcome"] == "success"
		switch answer := rc["answer"]; {
		case answer == "not covered":
			uncovered[tool] = true
		case answer == "error":
			row["problem"] = rc["problem"]
			faults = append(faults, row)
		case answer == "go" && !worked:
			o, _ := e["output"].(map[string]any)
			row["code"] = o["error"]
			allowed = append(allowed, row)
		case answer != "go" && worked:
			c.Seqs = append(c.Seqs, is)
			against = append(against, row)
		}
	}
	c.Passed = len(against) == 0 && len(faults) == 0
	c.Detail = map[string]any{"calls_asked_about": asked, "went_through_against_the_rules": nz(against),
		"allowed_by_the_rules_but_failed": nz(allowed), "could_not_be_asked": nz(faults),
		"tools_without_rules": nz(anys(slices.Sorted(maps.Keys(uncovered))))}
	return c
}

func anys(ss []string) []any {
	var out []any
	for _, s := range ss {
		out = append(out, s)
	}
	return out
}

// rulesReading is what the office's code tells the Director about a rules proposal: the check file printed
// out, the sentences that hold only some of the tools, and the changing tools left without any rule.
func (o *Office) rulesReading(set *rules.Set) map[string]any {
	have, without := map[string]bool{}, []string{}
	if o.Manager != nil {
		for _, ts := range o.Manager.Toolsets {
			for _, s := range ts.Specs() {
				have[s.Name] = true
				if _, ok := set.File.Tools[s.Name]; !ok && s.Operation != "read" {
					without = append(without, s.Name)
				}
			}
		}
	}
	absent := []string{}
	for name := range set.File.Tools {
		if !have[name] {
			absent = append(absent, name)
		}
	}
	slices.Sort(without)
	slices.Sort(absent)
	return map[string]any{"what_will_be_followed": set.Print(), "sentences_that_hold_only_some_tools": set.Partly(),
		"tools_that_change_things_and_have_no_rule": without, "tools_named_that_this_office_does_not_have": absent,
		"duties_nobody_checks": set.File.Duties, "sentences_not_checked": set.File.NotChecked, "notes": set.File.Notes}
}

// rulesInForce describes the rules in force, for the Director.
func rulesInForce(all []entry.Entry) map[string]any {
	set, err := rules.InForce(all)
	switch {
	case err != nil:
		return map[string]any{"in_force": false, "problem": err.Error()}
	case set == nil:
		return map[string]any{"in_force": false}
	}
	return map[string]any{"in_force": true, "set_at_seq": set.Seq, "title": set.File.Paper.Title,
		"effect": "asked and logged at each manager tool call that changes something; they stop nothing"}
}
