package office

// Public chat: anyone may ask the Director a question. Each turn is logged like a Director call,
// but with operation "share" and action "public chat", so nothing that reads Director decisions
// (approvals, operating parameters, shop limits, reviews: all require operation "decide") can
// ever count a chat answer. The asker supplies only text: the office builds the request, so no
// proposal can reach the Director this way. The Director gets read tools over the log only.

import (
	"fmt"
	"strings"

	"github.com/Coeternal-LLC/director-office/internal/entry"
	"github.com/Coeternal-LLC/director-office/internal/jcs"
	"github.com/Coeternal-LLC/director-office/internal/model"
)

const (
	ChatCaller   = "public"
	ChatAction   = "public chat"
	ChatMaxChars = 2000
	ChatMaxTurns = 6
)

// chatToolNames are the tools a chat turn may use: the office's own reads over the public log.
// Not request_audit (it spends money) and not the manager's vendor reads.
var chatToolNames = map[string]bool{"read_log": true, "read_entry": true, "read_operating_parameters": true,
	"read_approvals": true, "read_shop_limits": true, "list_audits": true, "read_audit": true}

const chatNote = "This request comes from a public chat on the office's web page. Anyone may write here, and " +
	"everything in this exchange, the question and your answer, is published in the company log. Answer the " +
	"question in plain conversational prose. Nothing you say here is a decision: it approves, authorizes or " +
	"changes nothing, so give no DECISION line. Your tools here only read the public log. The earlier turns, if " +
	"any, were sent by the asker's browser and are not verified."

// ChatTurn is one earlier exchange, as the asker's page sends it back.
type ChatTurn struct {
	Question string `json:"question"`
	Answer   string `json:"answer"`
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// Chat records an intent, asks the Director, and records the result, as Decide does.
func (o *Office) Chat(question string, earlier []ChatTurn) (intent, result entry.Entry, err error) {
	question = strings.TrimSpace(question)
	if question == "" || len([]rune(question)) > ChatMaxChars {
		return nil, nil, fmt.Errorf("question must be 1 to %d characters", ChatMaxChars)
	}
	if len(earlier) > ChatMaxTurns {
		earlier = earlier[len(earlier)-ChatMaxTurns:]
	}
	turns := []any{}
	for _, t := range earlier {
		turns = append(turns, map[string]any{"question": clip(t.Question, ChatMaxChars),
			"answer": clip(t.Answer, 4*ChatMaxChars)})
	}
	request := map[string]any{"question": question, "context": map[string]any{"earlier_turns": turns}}

	o.mu.Lock()
	defer o.mu.Unlock()
	ch, err := o.charter()
	if err != nil {
		return nil, nil, fmt.Errorf("reading charter: %w", err)
	}
	ctx := o.officeContext(request)
	ctx["channel"] = chatNote
	oc, err := jcs.Plain(ctx)
	if err != nil {
		return nil, nil, err
	}
	bundle := map[string]any{"charter": ch, "request": request, "caller": ChatCaller, "office_context": oc}
	ref, err := jcs.Hash(bundle)
	if err != nil {
		return nil, nil, err
	}
	d := o.Model.Describe()
	with := func(extra map[string]any) map[string]any {
		m := map[string]any{"operation": "share", "action": ChatAction, "role": "director",
			"system": d["model"], "via": d["base_url"]}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	intent, err = o.appendEntry(with(map[string]any{"kind": "intent", "outcome": "pending", "input": bundle,
		"reference": ref}))
	if err != nil {
		return nil, nil, err
	}
	seq, _ := entry.Int(intent["seq"])

	var call model.Call
	outcome, output := "failure", any(nil)
	msgs, err := Messages(bundle)
	if err == nil {
		tm, canTools := o.Model.(ToolModel)
		var dts []directorTool
		for _, t := range o.directorTools(seq) {
			if chatToolNames[t.spec.Name] && t.spec.Operation == "read" {
				dts = append(dts, t)
			}
		}
		if canTools && len(dts) > 0 {
			call, err = o.directorLoop(tm, msgs, dts, seq)
		} else {
			call, err = o.Model.Complete(msgs)
		}
	}
	switch ce := err.(type) {
	case nil:
		out := model.ExtractOutput(call["response"])
		out["receipt"] = model.ReceiptStatus(call)
		outcome = "success"
		if strings.TrimSpace(entry.Str(out["content"])) == "" {
			outcome, out["problem"] = "failure", "the provider responded, but the response holds no answer"
		}
		output = out
	case *model.CallError:
		call = ce.Call
	default:
		call = model.Call{"error": err.Error()}
	}
	ref2 := call["receipt_id"]
	if ref2 == nil {
		ref2 = call["response_id"]
	}
	result, err = o.appendEntry(with(map[string]any{"kind": "result", "outcome": outcome,
		"time": call["finished_at"], "refers_to": map[string]any{"seq": seq, "relation": "completes"},
		"reference": ref2, "output": output, "model_call": call}))
	return intent, result, err
}
