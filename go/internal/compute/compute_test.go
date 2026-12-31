package compute

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
)

type fake func(*http.Request) (*http.Response, error)

func (f fake) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestExactMicroAndHistoryWindow(t *testing.T) {
	for _, v := range []string{"0.0000001", "1e10", "1/2", "-9007199254740992", "invalid"} {
		if _, err := micro(json.Number(v)); err == nil {
			t.Fatal("rounded", v)
		}
	}
	if v, err := micro("-13.000004"); err != nil || v != -13000004 {
		t.Fatal(v, err)
	}
	first := snapshot{History: strings.Split("0123456789", "")}
	next := snapshot{History: strings.Split("x012345678", "")}
	v := event{CreatedAt: "1970-01-01T00:00:10Z"}
	if !verifyChange(first, next, v, 9, 12) || verifyChange(first, next, v, 11, 12) {
		t.Fatal("incorrect rollover")
	}
	next.History[0] = "9"
	if verifyChange(first, next, v, 9, 12) {
		t.Fatal("duplicate charge")
	}
}
func TestSIWEOneOpinionExactIndependentLedger(t *testing.T) {
	a, err := eth.NewAccount(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	j := e.Job{Office: &e.Office{Clock: func() time.Time { return now }, Available: func() bool { return true }, Check: func(context.Context, string) error { return nil }},
		Context: context.Background(), Request: e.Request{Op: "opinion", ID: "one"}}
	sent := false
	before := snapshot{Balance: 1_000_000, Ready: true, History: []string{e.SHA([]byte("credit"))}}
	r := request{Before: before, Prompt: "synthetic question", Tokens: 8}
	mismatch, tools := false, false
	c := client{Job: j, wallet: a, route: route{Ceiling: 2_000_000, Model: "demo"}, id: "one"}
	c.http = &http.Client{Transport: fake(func(req *http.Request) (*http.Response, error) {
		var siwe map[string]any
		h, err := base64.StdEncoding.DecodeString(req.Header.Get("SIGN-IN-WITH-X"))
		if err != nil || json.Unmarshal(h, &siwe) != nil || siwe["uri"] != req.URL.String() || siwe["address"] != a.Hex() || siwe["signature"] == nil {
			t.Fatal("SIWE request")
		}
		var result any
		balance := 1.0
		if sent {
			balance = 0.75
		}
		switch req.URL.Path {
		case "/api/v1/x402/balance/" + a.Hex():
			result = map[string]any{"data": map[string]any{"balanceUsd": balance, "canConsume": true, "walletAddress": a.Hex()}}
		case "/api/v1/x402/transactions/" + a.Hex():
			entries := []any{map[string]any{"id": "credit", "balanceAfter": 1}}
			if sent {
				if mismatch {
					balance = 0.50
				}
				entries = append([]any{map[string]any{"id": "new", "type": "CHARGE", "modelId": "demo", "amount": -0.25, "createdAt": now.Format(time.RFC3339), "balanceAfter": balance}}, entries...)
			}
			result = map[string]any{"data": map[string]any{"walletAddress": a.Hex(), "currentBalance": balance, "transactions": entries, "pagination": map[string]int{"limit": 10, "offset": 0}}}
		case chat:
			var q map[string]any
			if sent || req.Method != "POST" || req.Header.Get("Idempotency-Key") != "one" || json.NewDecoder(req.Body).Decode(&q) != nil || q["tools"] != nil || q["model"] != "demo" {
				t.Fatal("incorrect dispatch")
			}
			sent = true
			msg := map[string]any{"role": "assistant", "content": "synthetic opinion"}
			if tools {
				msg["tool_calls"] = []any{true}
			}
			result = map[string]any{"model": "demo", "choices": []any{map[string]any{"message": msg}}, "usage": map[string]any{"completion_tokens": 5}}
		default:
			t.Fatal(req.URL.Path)
		}
		b, _ := json.Marshal(result)
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(b))}, nil
	})}
	result, err := c.execute(r)
	if err != nil || result.(map[string]any)["cost_micro"] != int64(250000) {
		t.Fatal(err)
	}
	sent, mismatch = false, true
	if _, err = c.execute(r); err != e.Uncertain {
		t.Fatal("discordant ledger")
	}
	sent, mismatch, tools = false, false, true
	if _, err = c.execute(r); err != e.Uncertain {
		t.Fatal("invalid tool call")
	}
}
