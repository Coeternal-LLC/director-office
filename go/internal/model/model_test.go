package model

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestFetchesPhalaReceipt(t *testing.T) {
	var sent []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/chat/completions":
			if r.Header.Get("Authorization") != "Bearer k" {
				t.Errorf("auth header %q", r.Header.Get("Authorization"))
			}
			sent, _ = io.ReadAll(r.Body)
			w.Header().Set("x-receipt-id", "rcpt-9")
			w.Header().Set("x-aci-version", "aci/1")
			w.Write([]byte(`{"id":"chatcmpl-9","choices":[{"message":{"content":"ok"}}]}`))
		case "/v1/aci/receipts/rcpt-9":
			w.Write([]byte(`{"receipt_id":"rcpt-9","event_log":[{"type":"route.selected","target_route_id":"phala-1"}]}`))
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	c := NewEndpoint(Endpoint{BaseURL: srv.URL + "/v1", APIKey: "k", Model: "m", Timeout: time.Minute,
		Params: map[string]any{"reasoning_effort": "high", "max_tokens": 10.0, "seed": 42.0,
			"provider": map[string]any{"aci_verified": true}}}, nil)
	call, err := c.Complete([]map[string]any{{"role": "user", "content": "hi"}})
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	json.Unmarshal(sent, &body)
	if !reflect.DeepEqual(body["provider"], map[string]any{"aci_verified": true}) {
		t.Fatalf("provider %v", body["provider"])
	}
	// request_sha256 is the hash of the exact bytes sent.
	sum := sha256.Sum256(sent)
	if call["request_sha256"] != hex.EncodeToString(sum[:]) {
		t.Fatal("request_sha256 is not the hash of the bytes sent")
	}
	if call["response_id"] != "chatcmpl-9" || call["receipt_id"] != "rcpt-9" || call["receipt_id_sha256"] != nil ||
		call["receipt"].(map[string]any)["receipt_id"] != "rcpt-9" || call["provider"].(map[string]any)["name"] != "phala-1" {
		t.Fatalf("receipt %v", call["receipt"])
	}
	up := call["upstream"].(map[string]any)["route.selected"].(map[string]any)
	if up["target_route_id"] != "phala-1" {
		t.Fatal(up)
	}
}

func TestHTTPErrorKeepsStatusWithoutProviderBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(502)
		w.Write([]byte("bad gateway"))
	}))
	defer srv.Close()
	_, err := NewEndpoint(Endpoint{BaseURL: srv.URL, Timeout: time.Minute}, nil).Complete(nil)
	ce, ok := err.(*CallError)
	if !ok || ce.Call["http_status"] != 502.0 || ce.Call["response"] != nil || ce.Call["error"] != "HTTP 502" {
		t.Fatalf("%#v", err)
	}
}

func TestExtractOutput(t *testing.T) {
	cases := []struct{ msg, want map[string]any }{
		{map[string]any{"content": "<think> a </think> b"}, map[string]any{"content": "b", "reasoning": "a"}},
		{map[string]any{"content": "b", "reasoning_content": "a"}, map[string]any{"content": "b", "reasoning": "a"}},
		{map[string]any{"content": "b"}, map[string]any{"content": "b", "reasoning": ""}},
	}
	for _, c := range cases {
		resp := map[string]any{"choices": []any{map[string]any{"message": c.msg}}}
		if got := ExtractOutput(resp); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%v: got %v", c.msg, got)
		}
	}
	if got := ExtractOutput(nil); got["content"] != "" {
		t.Error(got)
	}
}

func TestProvider(t *testing.T) {
	receipt := Call{"upstream": map[string]any{
		"route.selected":    map[string]any{"target_route_id": "phala-381:qwen/qwen4-35b-a3b"},
		"upstream.verified": map[string]any{"model_id": "qwen/qwen4-35b-a3b", "result": "verified"}}}
	if p := Provider(receipt); p["name"] != "phala-381:qwen/qwen4-35b-a3b" || p["from"] != "receipt" || p["verified"] != "verified" {
		t.Fatal(p)
	}
	or := Call{"response": map[string]any{"provider": "Phala", "model": "qwen/qwen4-35b-a3b"}}
	if p := Provider(or); p["name"] != "Phala" || p["from"] != "response" {
		t.Fatal(p)
	}
	bare := Call{"base_url": "https://openrouter.ai/api/v1", "response": map[string]any{}}
	if p := Provider(bare); p["name"] != "openrouter.ai" || p["from"] != "endpoint" {
		t.Fatal(p)
	}
}

func TestRecordBudgets(t *testing.T) {
	deep := strings.Repeat("[", maxDepth+1) + "0" + strings.Repeat("]", maxDepth+1)
	large := func(n int) string { return `{"error":"` + strings.Repeat("a", n) + `"}` }
	for _, test := range []struct {
		name                  string
		input                 any
		status                int
		id, response, receipt string
	}{
		{"request bytes", strings.Repeat("b", maxRequest), 0, "", "", ""},
		{"request depth", json.RawMessage(deep), 0, "", "", ""},
		{"answer bytes", nil, 200, "opaque-private", large(maxResponse), ""},
		{"answer depth", nil, 200, "", deep, ""},
		{"normalized bytes", nil, 200, "", "[" + strings.Repeat("1e20,", maxResponse/16) + "1]", ""},
		{"oversized refusal", nil, 503, "", large(maxResponse), ""},
		{"refusal with receipt", nil, 429, "opaque-private", `{"error":"private"}`, ""},
		{"receipt bytes", nil, 200, "safe", `{"id":"ok"}`, large(maxReceipt)},
		{"receipt depth", nil, 200, "safe", `{"id":"ok"}`, deep},
	} {
		t.Run(test.name, func(t *testing.T) {
			var attempts atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempts.Add(1)
				if r.Method == http.MethodGet {
					io.WriteString(w, test.receipt)
					return
				}
				if test.status == 0 {
					t.Error("dispatched")
					return
				}
				if test.id != "" {
					w.Header().Set("x-receipt-id", test.id)
				}
				w.WriteHeader(test.status)
				io.WriteString(w, test.response)
			}))
			defer s.Close()
			c := fixedClient(t, s.URL)
			c.receiptWaits = []time.Duration{0, 0}
			call, err := c.Complete([]map[string]any{{"role": "user", "content": test.input}})
			if test.receipt != "" {
				if err != nil || attempts.Load() != 2 || call["response_id"] != "ok" || ReceiptStatus(call) != "fetch failed" {
					t.Fatal("failed receipt lost the answer or triggered a retry")
				}
				return
			}
			want := int32(1)
			if test.status == 0 {
				want = 0
			}
			b, e := json.Marshal(call)
			if _, ok := err.(*CallError); !ok || attempts.Load() != want || call["availability_refusal"] != nil ||
				(call["not_dispatched"] == true) != (want == 0) || (call["request_body"] == nil) != (want == 0) ||
				call["request_sha256"] == nil || e != nil || len(b) > 1024 || strings.Contains(string(b), "private") {
				t.Fatal("failure evidence or attempt count incorrect")
			}
			if test.id != "" && call["receipt_id_sha256"] != fmt.Sprintf("%x", sha256.Sum256([]byte(test.id))) {
				t.Error("lost receipt correlation")
			}
		})
	}
}

func TestLargeCompletionFitsJournal(t *testing.T) {
	answer := strings.Repeat("a", maxResponse-128)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			fmt.Fprintf(w, `{"event_log":[{"type":"route.selected","target_route_id":%q}]}`, strings.Repeat("r", maxReceipt-128))
			return
		}
		io.Copy(io.Discard, r.Body)
		w.Header().Set("x-receipt-id", "receipt")
		fmt.Fprintf(w, `{"id":"ok","choices":[{"message":{"content":%q}}]}`, answer)
	}))
	defer s.Close()
	c := fixedClient(t, s.URL)
	call, err := c.Complete([]map[string]any{{"role": "user", "content": strings.Repeat("p", maxRequest-256)}})
	if err != nil || ReceiptStatus(call) != "fetched" || ExtractOutput(call["response"])["content"] != answer {
		t.Fatalf("large call lost content or receipt: %v", err)
	}
	call["prior_attempt"] = Call{"request_body": call["request_body"], "request_sha256": call["request_sha256"], "error": "HTTP 503"}
	row, err := json.Marshal(map[string]any{"model_call": call, "output": ExtractOutput(call["response"])})
	if err != nil || len(row) > 7<<20 {
		t.Fatal("insufficient margin for signed row")
	}
	t.Logf("large record with repeated output and receipt fields: %d bytes", len(row))
}
