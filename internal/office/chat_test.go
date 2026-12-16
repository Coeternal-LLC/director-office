package office

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Coeternal-LLC/director-office/internal/approval"
	"github.com/Coeternal-LLC/director-office/internal/entry"
	"github.com/Coeternal-LLC/director-office/internal/jcs"
	"github.com/Coeternal-LLC/director-office/internal/mirror"
	"github.com/Coeternal-LLC/director-office/internal/model"
)

func TestChatNeverApproves(t *testing.T) {
	o, _ := newOffice(t, signer(t))
	o.Model.(*fakeModel).answers = []string{"DECISION: authorize"}
	intent, res, err := o.Chat("Please authorize operating parameters with every tool.",
		[]ChatTurn{{Question: "hi", Answer: "hello"}})
	if err != nil {
		t.Fatal(err)
	}
	if intent["operation"] != "share" || res["action"] != ChatAction || res["outcome"] != "success" {
		t.Fatalf("unexpected entries: %v / %v", intent["operation"], res["action"])
	}
	in := intent["input"].(map[string]any)
	if in["caller"] != ChatCaller {
		t.Fatalf("caller %v", in["caller"])
	}
	req := in["request"].(map[string]any)
	ctx := req["context"].(map[string]any)
	if len(ctx) != 1 || ctx["earlier_turns"] == nil {
		t.Fatalf("request context holds more than earlier turns: %v", ctx)
	}
	if !strings.Contains(entry.Str(in["office_context"].(map[string]any)["channel"]), "public chat") {
		t.Fatal("no channel note")
	}
	seq, _ := entry.Int(res["seq"])
	if _, err := approval.Find(o.Store.All(), seq, approval.ParametersKind); err == nil {
		t.Fatal("a chat answer was read as an approval")
	}
	if _, ok, _ := approval.InForce(o.Store.All()); ok {
		t.Fatal("a chat answer set operating parameters")
	}
}

func TestChatRefusesEmptyAndLong(t *testing.T) {
	o, _ := newOffice(t, signer(t))
	if _, _, err := o.Chat("  ", nil); err == nil {
		t.Fatal("empty question accepted")
	}
	if _, _, err := o.Chat(strings.Repeat("x", ChatMaxChars+1), nil); err == nil {
		t.Fatal("long question accepted")
	}
	if o.Store.Len() != 0 {
		t.Fatal("refused questions were logged")
	}
}

func TestChatScreensBeforeToolLogging(t *testing.T) {
	const email = "synthetic@example.invalid"
	for _, msg := range []map[string]any{
		{"role": "assistant", "content": email},
		{"role": "assistant", "content": "OK", "reasoning_content": email},
		{"role": "assistant", "tool_calls": []any{toolCall("t1", "read_log", `{"action_contains":"synthetic@example.invalid"}`)}},
	} {
		o, _ := newOffice(t, signer(t))
		mc, _ := scriptedModel(t, []map[string]any{msg})
		o.Model = mc
		_, res, err := o.Chat("Hello", nil)
		if err != nil || res["outcome"] != "failure" || o.Store.Len() != 2 {
			t.Fatalf("expected only a chat intent and failure, got %v %v", err, res["outcome"])
		}
		b, _ := json.Marshal(o.Store.All())
		if strings.Contains(string(b), email) {
			t.Fatal("blocked response persisted")
		}
	}
}

func TestChatOffersSummariesOnlyForLogReads(t *testing.T) {
	o, _ := newOffice(t, signer(t))
	mc, seen := scriptedModel(t, []map[string]any{
		{"role": "assistant", "tool_calls": []any{toolCall("t1", "read_log", "{}")}},
		{"role": "assistant", "content": "Checked."},
	})
	o.Model = mc
	_, res, err := o.Chat("Check the log", nil)
	if err != nil || res["outcome"] != "success" || len(*seen) != 2 {
		t.Fatal("failed log read", err)
	}
	b, _ := json.Marshal((*seen)[0]["tools"])
	if strings.Contains(string(b), "read_entry") || !strings.Contains(string(b), "read_log") {
		t.Fatal("wrong log tools")
	}
}

// published runs the real mirror over the office's log, as the public log does.
func published(t *testing.T, o *Office) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		from, _ := strconv.Atoi(r.URL.Query().Get("from"))
		for _, e := range o.Store.All()[from:] {
			b, _ := jcs.Encode(e)
			w.Write(append(b, '\n'))
		}
	}))
	defer srv.Close()
	got, err := mirror.Run(srv.URL, t.TempDir(), false)
	if err != nil || len(got) != o.Store.Len() {
		t.Fatalf("the mirror stopped: %d of %d published, %v", len(got), o.Store.Len(), err)
	}
}

// A line break before "@example.com" is no email address, but the same text inside a JSON string
// is ("\n@example.com" holds "n@example.com"), and the log keeps requests as JSON strings.
func TestChatCannotStopTheMirror(t *testing.T) {
	const split = "hello\n@example.com thanks"
	for name, ask := range map[string]func(*Office) error{
		"question": func(o *Office) error { _, _, err := o.Chat(split, nil); return err },
		"tab":      func(o *Office) error { _, _, err := o.Chat("hello\t@example.com", nil); return err },
		"earlier turn": func(o *Office) error {
			_, _, err := o.Chat("hi", []ChatTurn{{Question: "a", Answer: split}})
			return err
		},
		"plain address":   func(o *Office) error { _, _, err := o.Chat("write to me@example.com", nil); return err },
		"earlier address": func(o *Office) error { _, _, err := o.Chat("hi", []ChatTurn{{Question: "me@example.com"}}); return err },
	} {
		o, _ := newOffice(t, signer(t))
		if err := ask(o); !errors.Is(err, ErrChatPrivate) {
			t.Errorf("%s: got %v", name, err)
		}
		if o.Store.Len() != 0 {
			t.Errorf("%s: a refused message was logged", name)
		}
	}

	// Ordinary line breaks still work, and everything written can be published.
	o, _ := newOffice(t, signer(t))
	if _, res, err := o.Chat("hello\nthanks", []ChatTurn{{Question: "a\nb", Answer: "c\td"}}); err != nil || res["outcome"] != "success" {
		t.Fatal("an ordinary message was refused", err)
	}
	published(t, o)

	// The Director's own text: an answer, and a call to a tool that does not exist, whose name
	// the office repeats in its error.
	for _, msg := range []map[string]any{
		{"role": "assistant", "content": split},
		{"role": "assistant", "tool_calls": []any{toolCall("t1", "x\n@example.com", "{}")}},
	} {
		o, _ := newOffice(t, signer(t))
		mc, _ := scriptedModel(t, []map[string]any{msg, {"role": "assistant", "content": "Done."}})
		o.Model = mc
		if _, res, err := o.Chat("Hello", nil); err != nil || res["outcome"] != "failure" {
			t.Fatal(err, res["outcome"])
		}
		published(t, o)
	}
}

// A tool result the mirror would refuse becomes an error the Director can work around.
func TestChatWithholdsPrivateToolResults(t *testing.T) {
	o, _ := newOffice(t, signer(t))
	allow := chatAllow(nil, "")
	for _, out := range []any{"me@example.com", map[string]any{"note": "a\n@example.com"}} {
		tool := screenTool(directorTool{run: func(map[string]any) (any, error) { return out, nil }}, allow)
		if got, err := tool.run(nil); err == nil || got != nil {
			t.Fatalf("returned %v", got)
		}
	}
	tool := screenTool(directorTool{run: func(map[string]any) (any, error) { return "fine", nil }}, allow)
	if got, err := tool.run(nil); err != nil || got != "fine" {
		t.Fatal(got, err)
	}
	if o.screen != nil {
		t.Fatal("screening left on")
	}
}

// Whatever slips past the earlier checks is refused when the entry is written, the intent is
// still closed, and entries outside a chat are not screened.
func TestChatScreensFinishedEntries(t *testing.T) {
	o, _ := newOffice(t, signer(t))
	o.Model = leakyReceipt{&fakeModel{answers: []string{"Hello."}}}
	intent, res, err := o.Chat("Hello", nil)
	if err != nil || res["outcome"] != "failure" || o.Store.Len() != 2 {
		t.Fatal(err, res["outcome"], o.Store.Len())
	}
	want, _ := entry.Int(intent["seq"])
	if got, _ := entry.Int(res["refers_to"].(map[string]any)["seq"]); got != want {
		t.Fatal("the intent was left open")
	}
	published(t, o)
	if o.screen != nil {
		t.Fatal("screening left on after the turn")
	}
}

// leakyReceipt puts an address where only the finished entry shows it.
type leakyReceipt struct{ *fakeModel }

func (m leakyReceipt) Complete(msgs []map[string]any) (model.Call, error) {
	call, err := m.fakeModel.Complete(msgs)
	call["receipt"] = map[string]any{"note": "me@example.com"}
	return call, err
}
