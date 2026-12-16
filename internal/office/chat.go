package office

// Public chat: anyone may ask the Director a question. Each turn is logged like a Director call,
// but with operation "share" and action "public chat", so nothing that reads Director decisions
// (approvals, operating parameters, shop limits, reviews: all require operation "decide") can
// ever count a chat answer. The asker supplies only text: the office builds the request, so no
// proposal can reach the Director this way. The Director gets read tools over the log only.

import (
	"errors"
	"fmt"
	"strings"

	"github.com/Coeternal-LLC/director-office/internal/entry"
	"github.com/Coeternal-LLC/director-office/internal/jcs"
	"github.com/Coeternal-LLC/director-office/internal/leaks"
	"github.com/Coeternal-LLC/director-office/internal/model"
)

const (
	ChatCaller   = "public"
	ChatAction   = "public chat"
	ChatMaxChars = 2000
	ChatMaxTurns = 6
)

// chatToolNames are the tools a chat turn may use: the office's own reads over the public log.
// read_log gives summaries. Avoid read_entry, which also returns historical free text
// including other visitors' conversations. No vendor reads or paid audit requests.
var chatToolNames = map[string]bool{"read_log": true, "read_operating_parameters": true,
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

var ErrChatPrivate = errors.New("this message or its history may contain private information; remove it or start a new chat")

// Check every model response before directorLoop can log an intermediate tool call.
// Never publish raw provider errors, which may include request or response fragments.
type chatModel struct {
	ToolModel
	allow leaks.Allow
}

func (m chatModel) CompleteWith(messages []map[string]any, extra map[string]any) (model.Call, error) {
	return m.screen(m.ToolModel.CompleteWith(messages, extra))
}

func (m chatModel) screen(call model.Call, err error) (model.Call, error) {
	if err != nil {
		return nil, errors.New("chat model unavailable")
	}
	if len(leaks.Scan("response", call["response"], m.allow)) != 0 {
		return nil, ErrChatPrivate
	}
	return call, nil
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
	allow := leaks.Allow{Addresses: map[string]bool{}}
	allow.AllowAttested(o.Store.All())
	if len(leaks.Scan("request", request, allow)) != 0 {
		return nil, nil, ErrChatPrivate
	}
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
			call, err = o.directorLoop(chatModel{tm, allow}, msgs, dts, seq)
		} else {
			call, err = (chatModel{allow: allow}).screen(o.Model.Complete(msgs))
		}
	}
	if err == nil {
		out := model.ExtractOutput(call["response"])
		out["receipt"] = model.ReceiptStatus(call)
		outcome = "success"
		if strings.TrimSpace(entry.Str(out["content"])) == "" {
			outcome, out["problem"] = "failure", "the provider responded, but the response holds no answer"
		}
		output = out
	} else {
		call = model.Call{"error": "chat response unavailable"}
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
