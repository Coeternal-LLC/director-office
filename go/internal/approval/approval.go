// Package approval is the office's one check that a Director decision approves an action. It is
// shared by the toolsets that need one, so every approval is read the same way:
//
//   - Someone asks the Director (POST /decide) with a proposal in the request's context, under
//     ProposalKey, naming its kind and its exact terms.
//   - The Director answers. Only a successful decision whose DECISION line is exactly "authorize"
//     approves; anything else ("yes, subject to…", "decline", a conditional) does not, because
//     conditions cannot be checked by code.
//   - The toolset finds that decision by its log seq (Find), checks the call's terms match the
//     proposal (Match), and checks no earlier call used it (Used). One approval, one action.
//
// The log is the only record: nothing is kept outside it.
package approval

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
)

const (
	// ProposalKey is where a proposal sits in a Director request's context. The proposal's "kind"
	// names what it is for (for example "printify_product").
	ProposalKey = "proposal"
	// Verdict is the only decision that approves.
	Verdict = "authorize"
	// SeqArg is the tool argument that names the approving decision's log seq.
	SeqArg = "authorization_seq"

	toolPrefix = "manager tool: " // the action of a manager tool call (go/internal/office/manager.go)
)

// Grant is an approval read from the log.
type Grant struct {
	Seq        int            // the Director's decision (result entry)
	RequestSeq int            // the request it answers (intent entry)
	Proposal   map[string]any // the proposal, as the request held it
}

// Decision reads the DECISION line of a Director result, lowercased and trimmed; "" when there is
// none. The same rule as office.Decision and shop.Decision.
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

// Find returns the grant at seq, or why that entry does not approve a proposal of this kind.
func Find(all []entry.Entry, seq int, kind string) (Grant, error) {
	if seq < 0 || seq >= len(all) {
		return Grant{}, fmt.Errorf("%s %d is not in the log", SeqArg, seq)
	}
	res := all[seq]
	if res["kind"] != "result" || res["role"] != "director" || res["operation"] != "decide" {
		return Grant{}, fmt.Errorf("seq %d is not a Director decision", seq)
	}
	if res["outcome"] != "success" {
		return Grant{}, fmt.Errorf("the Director call at seq %d did not succeed", seq)
	}
	if d := Decision(res); d != Verdict {
		return Grant{}, fmt.Errorf("the Director's decision at seq %d is %q; only %q approves", seq, d, Verdict)
	}
	ref, _ := res["refers_to"].(map[string]any)
	rs, ok := entry.Int(ref["seq"])
	if !ok || rs < 0 || rs >= seq || all[rs]["kind"] != "intent" || all[rs]["role"] != "director" {
		return Grant{}, fmt.Errorf("seq %d does not answer a Director request", seq)
	}
	in, _ := all[rs]["input"].(map[string]any)
	req, _ := in["request"].(map[string]any)
	ctx, _ := req["context"].(map[string]any)
	prop, _ := ctx[ProposalKey].(map[string]any)
	if prop == nil || prop["kind"] != kind {
		return Grant{}, fmt.Errorf("the request at seq %d holds no %q proposal (context.%s.kind)", rs, kind, ProposalKey)
	}
	return Grant{Seq: seq, RequestSeq: rs, Proposal: prop}, nil
}

// Used reports an earlier use of the grant at seq by the manager tool named tool: a call that
// cited it and did not fail. A call with no result yet counts as a use (it may have acted), except
// the call being made now, whose intent hash is self.
func Used(all []entry.Entry, seq int, tool, self string) error {
	action := toolPrefix + tool
	outcome := map[int]any{}
	for _, e := range all {
		if e["kind"] != "result" || e["action"] != action {
			continue
		}
		ref, _ := e["refers_to"].(map[string]any)
		if is, ok := entry.Int(ref["seq"]); ok {
			outcome[is] = e["outcome"]
		}
	}
	for _, e := range all {
		if e["kind"] != "intent" || e["action"] != action || (self != "" && e["entry_sha256"] == self) {
			continue
		}
		in, _ := e["input"].(map[string]any)
		var args map[string]any
		if json.Unmarshal([]byte(entry.Str(in["arguments_text"])), &args) != nil {
			continue
		}
		if n, ok := args[SeqArg].(float64); !ok || int(n) != seq || n != float64(int(n)) {
			continue
		}
		is, _ := entry.Int(e["seq"])
		switch outcome[is] {
		case "failure":
			continue
		case nil:
			return fmt.Errorf("the approval at seq %d was already cited by %s at seq %d, which has no result", seq, tool, is)
		default:
			return fmt.Errorf("the approval at seq %d was already used by %s at seq %d", seq, tool, is)
		}
	}
	return nil
}

// Match lists how args differ from the proposal on the given keys; nil means they match. Numbers
// compare by value; lists named in sets compare as sets. A key missing from both matches.
func Match(prop, args map[string]any, keys []string, sets ...string) []string {
	isSet := map[string]bool{}
	for _, k := range sets {
		isSet[k] = true
	}
	var diffs []string
	for _, k := range keys {
		p, a := norm(prop[k], isSet[k]), norm(args[k], isSet[k])
		if !reflect.DeepEqual(p, a) {
			diffs = append(diffs, fmt.Sprintf("%s: approved %s, called with %s", k, show(prop[k]), show(args[k])))
		}
	}
	return diffs
}

func norm(v any, set bool) any {
	switch x := v.(type) {
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case string:
		return strings.TrimSpace(x)
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = norm(e, false)
		}
		if set {
			sort.Slice(out, func(i, j int) bool { return fmt.Sprint(out[i]) < fmt.Sprint(out[j]) })
		}
		return out
	}
	return v
}

func show(v any) string {
	if v == nil {
		return "nothing"
	}
	b, _ := json.Marshal(v)
	return string(b)
}
