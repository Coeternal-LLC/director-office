package correspondence

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

type doc = map[string]any

var now = time.Date(2033, 3, 4, 1, 59, 0, 0, time.UTC)

const facts = "Ask what happened."

func brief() doc {
	return doc{"schema": "coeternal.assigned-case/v1", "case": "private-id", "task": "returns", "brief": "brief-id", "holder": "current-holder", "topic": "return", "expires_at": "2033-03-04T02:00:00Z", "untrusted_text": "How do I return the shirt?"}
}
func answer() doc {
	return doc{"schema": "coeternal.correspondence-draft/v1", "case": "private-id", "task": "returns", "brief": "brief-id", "holder": "current-holder", "text": "What happened to the shirt?"}
}
func completion(t *testing.T, b doc, text string) doc {
	t.Helper()
	messages, err := Prepare(b, facts, now)
	if err != nil {
		t.Fatal(err)
	}
	req := doc{"model": "assigned", "messages": messages, "max_tokens": 650, "temperature": 0.2, "provider": doc{"data_collection": "deny", "zdr": true, "allow_fallbacks": false, "require_parameters": true}}
	hash, err := jcs.Hash(req)
	if err != nil {
		t.Fatal(err)
	}
	return doc{"model": "assigned", "http_status": 200.0, "request_body": req, "request_sha256": hash, "response": doc{"model": "assigned", "choices": []any{doc{"message": doc{"content": text}, "finish_reason": "stop"}}, "usage": doc{"cost": 0.001}}}
}

func contextFor(b doc) (ReplyContext, Case) {
	text := str(b["untrusted_text"])
	hash := sha256.Sum256([]byte(text))
	c := Case{Reference: str(b["case"]), Sender: "buyer@example.test", MessageID: "<item-1@example.test>", Topic: str(b["topic"]), BodySHA256: hex.EncodeToString(hash[:]), OriginalText: text}
	return ReplyContext{Principal: "Spirit", Account: "retail", Support: "support@spirit.test", Task: str(b["task"]), Holder: str(b["holder"]), Recipient: c.Sender, CaseRef: c.Reference, Template: "individual_reply", BriefRef: str(b["brief"])}, c
}

func TestRustDisclosureDraftReceiptAndPreviewVectors(t *testing.T) {
	// Fixed timestamp variant of the original Rust support-draft test.
	// Expected values independently hashed from the Rust prompt, canonical
	// JSON payloads and original outbox arrays, excluding private headers.
	b := brief()
	plan, err := Plan(b, facts, now)
	if err != nil || !reflect.DeepEqual(plan, doc{
		"holder":          "current-holder",
		"brief_sha256":    "ba36f42aec4974fe4999edab5d796eb805b000b49909e4299d8659c844cfb953",
		"messages_sha256": "b63607dd712be64f5c6661a08f0fd3e994367c9b17614d0fa2e22d441319a379",
	}) {
		t.Fatal("changed disclosure plan", err)
	}
	call := completion(t, b, "What happened to the shirt?")
	draft, receipt, err := ReviewCompletion(b, facts, "assigned", call, now)
	if err != nil || !reflect.DeepEqual(draft, answer()) || !reflect.DeepEqual(receipt, doc{
		"model": "assigned", "reported_cost_usd": 0.001,
		"draft_sha256":    "58415623f2bbcc96cfd909b412883456d682f8ee381ad8f61f38c3f5f4c34e21",
		"response_sha256": "56e74389d54f32d1fe9400248c187dd6b25b745959a494591569c12c4faffec5",
		"request_sha256":  "bf1e86d209b8d5772b524082522d83c1fd3249d67e052623c85c6cafcc82ebe0",
	}) {
		t.Fatal("changed model receipt or unsigned answer", err)
	}
	ctx, c := contextFor(b)
	p, err := PreviewReply(ctx, c, b, draft, now)
	if err != nil || !p.Matches("a8b43b6cc7960dc44129ec9917ce092e068940c2fbd86b4fea86a9d972abb2c6") ||
		p.Logical != "b5491b43683339a435741533031423e6d4bb8b3e233b4e60493afe43310e2293" {
		t.Fatal("changed private message or thread digest", err)
	}
	p.Message["text"] = "Substituted answer."
	if p.Matches(p.MessageSHA256) {
		t.Fatal("post-review modification accepted")
	}
}

func TestIndividualRepliesAndDisclosureBoundaries(t *testing.T) {
	for _, item := range []struct{ topic, received, reply string }{
		{"general", "What size frame fits this print?", "Your maple frame takes an eight by ten inch print. The smaller print needs a mat."},
		{"return", "I received a scratched frame. How do I return the order?", "Please keep the scratched frame and its packaging while we review the damage. Which corner was affected?"},
		{"vendor", "Vendor question about the green design", "Please quote the green design on matte stock and tell us the minimum quantity."},
	} {
		b := brief()
		b["topic"], b["untrusted_text"], b["follow_up_to"] = item.topic, item.received, "prior-task"
		ctx, c := contextFor(b)
		call := completion(t, b, "<think>Private reasoning</think>  "+item.reply+"  ")
		prompt, err := jcs.Marshal(call["request_body"])
		if err != nil || !strings.Contains(string(prompt), item.received) {
			t.Fatal("missing message")
		}
		for _, private := range []string{ctx.Task, c.Sender, c.MessageID, ctx.Holder, ctx.CaseRef, ctx.BriefRef, "prior-task", "tools\":"} {
			if strings.Contains(string(prompt), private) {
				t.Fatal("case metadata or tools in model request")
			}
		}
		draft, _, err := ReviewCompletion(b, facts, "assigned", call, now)
		if err != nil || draft["text"] != item.reply {
			t.Fatal("wrong individual answer", err)
		}
		p, err := PreviewReply(ctx, c, b, draft, now)
		if err != nil || p.Message["text"] != item.reply || p.Message["subject"] != "Re: Your question for Spirit" {
			t.Fatal("individual replaced by template", err)
		}
	}
}

func TestPlainAndBriefNegativeBoundaries(t *testing.T) {
	for _, v := range []string{" ", "https://example.test", "Example@invalid.test", "WWW.example.test", "Please enter a passcode.", "Please log in.",
		"Help with account recovery", "API KEY", "a token", "Wire transfer", "Payment to bank account", "private key", "123456", "Bad\rline", "a\x00b", "a\u202eb", "a\u2067b", "<link>", "\xff"} {
		if Plain(v, false) == nil || Plain(v, true) == nil {
			t.Fatal("protected text accepted")
		}
	}
	for _, v := range []string{"We admit our fault.", "The refund was approved.", "This order has shipped.", "Return authorized.",
		"We accept.", "We owe you.", "I guarantee it.", "Your parcel was delivered.", "In transit", "Waiver of liability", "bcc:", "Tracking number"} {
		if Plain(v, false) != nil || Plain(v, true) == nil {
			t.Fatal("protected answer accepted or received text blocked")
		}
	}
	if Plain(strings.Repeat("é", 4000), false) != nil || Plain(strings.Repeat("é", 4001), false) == nil ||
		Plain(strings.Repeat("é", 2000), true) != nil || Plain(strings.Repeat("é", 2001), true) == nil {
		t.Fatal("byte limits changed")
	}
	for key, value := range map[string]any{"schema": "v0", "holder": "", "task": "../other", "case": nil, "brief": " ", "topic": "order", "expires_at": "2033-03-04T01:59:00Z", "untrusted_text": "login", "recipient": "other"} {
		b := brief()
		b[key] = value
		if _, err := Plan(b, facts, now); err == nil {
			t.Fatalf("invalid %s", key)
		}
	}
	if _, err := Prepare(brief(), "Reset the password.", now); err == nil {
		t.Fatal("unsafe facts accepted")
	}
}

func TestCompletionMismatches(t *testing.T) {
	b := brief()
	for _, kind := range []string{"call-model", "response-model", "request-model", "message", "hash", "tool", "legacy-function", "request-tools", "length", "failed", "error", "extra", "empty", "claim"} {
		call := completion(t, b, "Is the frame damaged?")
		response := object(call["response"])
		choice := object(response["choices"].([]any)[0])
		req := object(call["request_body"])
		message := object(choice["message"])
		switch kind {
		case "call-model":
			call["model"] = "other"
		case "response-model":
			response["model"] = "other"
		case "request-model":
			req["model"] = "other"
		case "message":
			req["messages"] = []any{}
		case "hash":
			call["request_sha256"] = "wrong"
		case "tool":
			message["tool_calls"] = []any{}
		case "legacy-function":
			message["function_call"] = doc{}
		case "request-tools":
			req["tools"] = []any{}
		case "length":
			choice["finish_reason"] = "length"
		case "failed":
			call["http_status"] = 500.0
		case "error":
			call["error"] = "private-model-error"
		case "extra":
			response["choices"] = []any{choice, choice}
		case "empty":
			message["content"] = nil
		case "claim":
			message["content"] = "I will pay you."
		}
		if kind != "hash" {
			call["request_sha256"], _ = jcs.Hash(req)
		}
		draft, receipt, err := ReviewCompletion(b, facts, "assigned", call, now)
		if err == nil || draft != nil || receipt != nil || strings.Contains(err.Error(), "private-model-error") {
			t.Fatalf("bad model %s accepted", kind)
		}
	}
}

func TestTemplateScopeAndIndividualReview(t *testing.T) {
	for name, topic := range map[string]any{"order_help": "order", "return_help": "return", "vendor_reply": "vendor"} {
		b := brief()
		b["topic"] = topic
		ctx, c := contextFor(b)
		p, err := PreviewReply(ctx, c, b, answer(), now)
		if err != nil {
			t.Fatal("manual answer refused", err)
		}
		ctx.Template, ctx.BriefRef = name, ""
		fixed, err := PreviewReply(ctx, c, nil, nil, now)
		if err != nil || fixed.Message["text"] == p.Message["text"] || fixed.Logical != p.Logical || fixed.Matches(p.MessageSHA256) {
			t.Fatal("template or logical thread mismatch")
		}
		if _, err := PreviewReply(ctx, c, b, answer(), now); err == nil {
			t.Fatal("individual answer inserted into template")
		}
		c.Topic = "general"
		if _, err := PreviewReply(ctx, c, nil, nil, now); err == nil {
			t.Fatal("template for wrong topic")
		}
	}
	b := brief()
	ctx, c := contextFor(b)
	for _, key := range []string{"task", "case", "holder", "brief", "amount_cents", "payment_intent", "return_evidence_sha256", "recipient", "subject", "bcc", "order_id", "headers"} {
		a := answer()
		a[key] = "substitution"
		if _, err := PreviewReply(ctx, c, b, a, now); err == nil {
			t.Fatalf("accepted %s", key)
		}
	}
	for _, kind := range []string{"recipient", "holder", "superseded", "case", "order", "evidence", "sender", "wrong-thread", "creator", "event", "changed-body"} {
		supplied, record := ctx, c
		changed := maps.Clone(b)
		switch kind {
		case "recipient":
			supplied.Recipient = "other@example.test"
		case "holder":
			supplied.Holder = "replacement"
		case "superseded":
			supplied.BriefRef = "newer"
		case "case":
			supplied.CaseRef = "other"
		case "order":
			supplied.OrderID = "order"
		case "evidence":
			supplied.EvidenceID = "evidence"
		case "sender":
			supplied.Support = c.Sender
		case "wrong-thread":
			record.MessageID = "<a@example.test>\nBCC: another"
		case "creator":
			supplied.Principal = "Creator"
		case "event":
			supplied.Template = "shipped"
		case "changed-body":
			changed["untrusted_text"] = "substitution"
		}
		if _, err := PreviewReply(supplied, record, changed, answer(), now); err == nil {
			t.Fatalf("unexpected %s", kind)
		}
	}
	raw := "First line\r\nSecond"
	hash := sha256.Sum256([]byte(raw))
	c.BodySHA256 = hex.EncodeToString(hash[:])
	if v, err := c.ReviewedText(raw); err != nil || v != "First line\nSecond" {
		t.Fatal("CRLF normalization")
	}
	if _, err := c.ReviewedText("First line\nSecond"); err == nil {
		t.Fatal("archived byte change missed")
	}
}
