package office

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Coeternal-LLC/director-office/internal/entry"
)

// A decision form is the set of acts a Director call may take, offered to the model as tools.
// The Director thinks in free text and then files exactly one act; the office reads that act,
// checks it, and records it in the result's output as `decision`. The tools give the Director no
// reach: nothing is looked up or run while it decides. What an act does happens afterwards, in
// the office, from the recorded decision.
//
// Decision record (coeternal.decision/v1), in output.decision:
//   - form: which form was offered
//   - status: "valid" (one known act, checks passed), "invalid" (unknown act, bad arguments, more
//     than one act, failed checks), or "missing" (no act filed)
//   - act, arguments: what was filed (null when missing)
//   - problems: why it is not valid
//
// Only a valid decision has any effect.

const DecisionFormat = "coeternal.decision/v1"

type Act struct {
	Name        string
	Description string
	Params      map[string]any // JSON Schema properties
	Required    []string
	Check       func(args map[string]any) []string // problems; nil means none
}

type DecisionForm struct {
	Name string
	Acts []Act
}

// Tools is the form as OpenAI-style function tools.
func (f *DecisionForm) Tools() []any {
	var out []any
	for _, a := range f.Acts {
		req := a.Required
		if req == nil {
			req = []string{}
		}
		out = append(out, map[string]any{"type": "function", "function": map[string]any{
			"name": a.Name, "description": a.Description,
			"parameters": map[string]any{"type": "object", "properties": a.Params, "required": req,
				"additionalProperties": false}}})
	}
	return out
}

// Read turns a chat completion into the decision record.
func (f *DecisionForm) Read(response any) map[string]any {
	rec := map[string]any{"format": DecisionFormat, "form": f.Name, "status": "missing", "act": nil,
		"arguments": nil, "problems": []any{}}
	problems := []any{}
	calls, _ := firstMessage(response)["tool_calls"].([]any)
	if len(calls) == 0 {
		rec["problems"] = []any{"no act was filed"}
		return rec
	}
	if len(calls) > 1 {
		problems = append(problems, fmt.Sprintf("%d acts were filed; exactly one is allowed, so only the first is read", len(calls)))
	}
	tc, _ := calls[0].(map[string]any)
	fn, _ := tc["function"].(map[string]any)
	name := entry.Str(fn["name"])
	rec["act"] = name
	var args map[string]any
	if err := json.Unmarshal([]byte(entry.Str(fn["arguments"])), &args); err != nil || args == nil {
		problems = append(problems, "arguments are not a JSON object")
		rec["arguments"] = entry.Str(fn["arguments"])
	} else {
		rec["arguments"] = args
	}
	var act *Act
	for i := range f.Acts {
		if f.Acts[i].Name == name {
			act = &f.Acts[i]
		}
	}
	if act == nil {
		problems = append(problems, fmt.Sprintf("%q is not one of this form's acts", name))
	} else if args != nil {
		for _, k := range act.Required {
			if _, ok := args[k]; !ok {
				problems = append(problems, fmt.Sprintf("missing argument %q", k))
			}
		}
		for k := range args {
			if _, ok := act.Params[k]; !ok {
				problems = append(problems, fmt.Sprintf("unknown argument %q", k))
			}
		}
		if act.Check != nil {
			for _, p := range act.Check(args) {
				problems = append(problems, p)
			}
		}
	}
	rec["problems"] = problems
	if len(problems) == 0 {
		rec["status"] = "valid"
	} else {
		rec["status"] = "invalid"
	}
	return rec
}

// DecisionOf returns the decision record in a Director result, or nil.
func DecisionOf(result entry.Entry) map[string]any {
	out, _ := result["output"].(map[string]any)
	d, _ := out["decision"].(map[string]any)
	return d
}

// ValidAct is the act of a valid decision, or "".
func ValidAct(result entry.Entry) string {
	d := DecisionOf(result)
	if d == nil || d["status"] != "valid" {
		return ""
	}
	return entry.Str(d["act"])
}

// Checks shared by forms.

func checkText(args map[string]any, key string, max int) []string {
	s, ok := args[key].(string)
	if !ok {
		return []string{fmt.Sprintf("%q must be text", key)}
	}
	if strings.TrimSpace(s) == "" || len(s) > max {
		return []string{fmt.Sprintf("%q must be 1 to %d characters", key, max)}
	}
	return nil
}

// checkSeqs: every cited sequence number must be one of allowed.
func checkSeqs(args map[string]any, key string, allowed map[int]bool) []string {
	v, ok := args[key]
	if !ok {
		return nil
	}
	list, ok := v.([]any)
	if !ok {
		return []string{fmt.Sprintf("%q must be a list of log sequence numbers", key)}
	}
	var bad []string
	for _, x := range list {
		n, ok := x.(float64)
		if !ok || n != float64(int(n)) || !allowed[int(n)] {
			bad = append(bad, fmt.Sprint(x))
		}
	}
	if len(bad) > 0 {
		return []string{fmt.Sprintf("%q cites entries that are not in the material reviewed: %s", key, strings.Join(bad, ", "))}
	}
	return nil
}
