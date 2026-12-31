// Package model is the OpenAI-compatible chat backend: Phala's confidential API by default, or
// any other such endpoint (OpenRouter, a self-hosted router or llama.cpp server) by changing
// MODEL_BASE_URL.
//
// When the endpoint issues receipts (Phala's ACI: an `x-receipt-id` header, fetched from
// /aci/receipts/{id}), the signed receipt is fetched and returned with the call, so the company
// log holds the provider's own proof that this request produced this response inside its TEE.
package model

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

// Call is the full record of one model call, as it goes into the company log's model_call.
type Call = map[string]any

// CallError retains bounded evidence, omitting private provider errors.
type CallError struct {
	Msg  string
	Call Call
}

func (e *CallError) Error() string { return e.Msg }

// Endpoint is one OpenAI-compatible model: where, which, with what fixed parameters.
type Endpoint struct {
	BaseURL string
	APIKey  string
	Model   string
	Params  map[string]any // sent with every request (reasoning_effort, temperature, provider, ...)
	Timeout time.Duration
}

type Client struct {
	ep           Endpoint
	http         *http.Client
	receiptWaits []time.Duration
	restricted   bool
}

// NewEndpoint is a client for one OpenAI-compatible endpoint.
func NewEndpoint(ep Endpoint, hc *http.Client) *Client {
	if hc == nil {
		hc = &http.Client{Timeout: ep.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	return &Client{ep: ep, http: hc, receiptWaits: []time.Duration{0, time.Second, 2 * time.Second, 4 * time.Second}}
}

// Describe is everything about the call except the secret.
func (c *Client) Describe() map[string]any {
	params := map[string]any{}
	if c.restricted {
		// NewRestricted pinned plain JSON. Never expose a mutable reference
		// to the nested provider constraints, including via prior call records.
		clone, _ := jcs.Plain(c.ep.Params)
		params = clone.(map[string]any)
	} else {
		for k, v := range c.ep.Params {
			params[k] = v
		}
	}
	return map[string]any{"base_url": c.ep.BaseURL, "model": c.ep.Model, "params": params}
}

func (c *Client) url(path string) string { return strings.TrimRight(c.ep.BaseURL, "/") + path }

// Leave space in the 8 MiB journal row for a prior refusal, copies of
// output, references, route and receipt fields, and the signed envelope.
// Reserve depth for wrappers in both the journal and the IPC frame.
const (
	maxDescription = 64 << 10
	maxRequest     = 2 << 20
	maxResponse    = 512 << 10
	maxReceipt     = 256 << 10
	maxDepth       = 48
)

var errSize = errors.New("model document exceeds byte limit")

// Check the normalized representation too. Compact wire numbers may
// expand in canonical JSON, and Go escapes HTML in the IPC frame.
func fits(v any, limit int) bool {
	b, err := json.Marshal(v)
	return err == nil && len(b) <= limit && shallow(v, maxDepth)
}

func shallow(v any, left int) bool {
	switch x := v.(type) {
	case map[string]any:
		if left == 0 {
			return false
		}
		for _, child := range x {
			if !shallow(child, left-1) {
				return false
			}
		}
	case []any:
		if left == 0 {
			return false
		}
		for _, child := range x {
			if !shallow(child, left-1) {
				return false
			}
		}
	}
	return true
}

func validReceiptID(id string) bool {
	return receiptSegment.MatchString(id) && id != "." && id != ".."
}

func (c *Client) do(method, url string, body []byte, max int64) (*http.Response, []byte, error) {
	req, err := http.NewRequest(method, url, bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.ep.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.ep.APIKey)
	}
	r, err := c.http.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer r.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.Body, max+1))
	if int64(len(raw)) > max {
		return r, nil, errSize
	}
	return r, raw, err
}

// receipt fetches the signed receipt. It can lag the response briefly, so retry a few times.
func (c *Client) receipt(id string) (any, any) {
	if !validReceiptID(id) {
		return nil, "invalid receipt identifier"
	}
	var lastErr string
	for _, wait := range c.receiptWaits {
		time.Sleep(wait)
		r, raw, err := c.do(http.MethodGet, c.url("/aci/receipts/"+id), nil, maxReceipt)
		if err == errSize {
			return nil, "oversized receipt"
		}
		if err != nil {
			return nil, "receipt request failed"
		}
		if r.StatusCode == http.StatusOK {
			v, err := jcs.Decode(raw)
			if err != nil || v == nil || !fits(v, maxReceipt) {
				return nil, "invalid or excessive receipt document"
			}
			return v, nil
		}
		lastErr = fmt.Sprintf("HTTP %d", r.StatusCode)
		if r.StatusCode != http.StatusAccepted && r.StatusCode != http.StatusNotFound {
			break
		}
	}
	if c.restricted {
		return nil, "receipt unavailable"
	}
	return nil, lastErr
}

// Complete sends messages and returns the call record, or a *CallError carrying it.
func (c *Client) Complete(messages []map[string]any) (Call, error) {
	return c.CompleteWith(messages, nil)
}

// CompleteWith also sends extra request fields, such as tools.
func (c *Client) CompleteWith(messages []map[string]any, extra map[string]any) (Call, error) {
	call := Call{"started_at": entry.Now(), "not_dispatched": true}
	fail := func(msg string) (Call, error) {
		call["error"], call["finished_at"] = msg, entry.Now()
		return call, &CallError{msg, call}
	}
	desc, err := jcs.Plain(c.Describe())
	if err != nil || !fits(desc, maxDescription) {
		return fail("invalid or excessive model configuration")
	}
	d := desc.(map[string]any)
	body := map[string]any{"model": d["model"], "messages": messages}
	for k, v := range d["params"].(map[string]any) {
		body[k] = v
	}
	for k, v := range extra {
		if c.restricted && k != "tools" && k != "tool_choice" {
			return nil, fmt.Errorf("restricted model procedure override")
		}
		body[k] = v
	}
	plainBody, err := jcs.Plain(body)
	if err != nil {
		return fail("invalid model request")
	}
	wire, err := jcs.Encode(plainBody)
	if err != nil {
		return fail("invalid model request")
	}
	call["request_sha256"] = fmt.Sprintf("%x", sha256.Sum256(wire))
	if len(wire) > maxRequest || !fits(plainBody, maxRequest) {
		return fail("model request exceeds record limits")
	}

	// Every dispatched attempt retains the exact in-budget request, even
	// if the answer is lost or too large to record.
	delete(call, "not_dispatched")
	for k, value := range d {
		call[k] = value
	}
	for _, k := range []string{"http_status", "response", "response_id", "receipt_id", "receipt", "receipt_error", "upstream", "provider", "error"} {
		call[k] = nil
	}
	call["request_body"] = plainBody
	r, raw, err := c.do(http.MethodPost, c.url("/chat/completions"), wire, maxResponse)
	if r != nil {
		call["http_status"] = float64(r.StatusCode)
		// A failure may echo private data even in a plausible receipt ID.
		if ids := r.Header.Values("x-receipt-id"); len(ids) == 1 && validReceiptID(ids[0]) {
			call["receipt_id_sha256"] = fmt.Sprintf("%x", sha256.Sum256([]byte(ids[0])))
			call["receipt_error"] = "not fetched after failed completion"
		}
	}
	if err == errSize {
		return fail("oversized model response")
	}
	if err != nil {
		if c.restricted {
			return fail("restricted model request failed")
		}
		return fail("model request failed")
	}
	v, decodeErr := jcs.Decode(raw)
	if decodeErr == nil && !fits(v, maxResponse) {
		return fail("model response exceeds record limits")
	}
	if r.StatusCode != http.StatusOK {
		if c.restricted && decodeErr == nil && availabilityRefusal(r, v) {
			call["availability_refusal"] = true
		}
		return fail(fmt.Sprintf("HTTP %d", r.StatusCode))
	}
	if len(r.Header.Values("x-receipt-id")) > 1 || len(r.Header.Values("x-aci-version")) > 1 {
		return fail("ambiguous receipt headers")
	}
	if decodeErr != nil || v == nil {
		return fail("invalid model response")
	}
	delete(call, "receipt_id_sha256")
	call["receipt_error"], call["response"], call["finished_at"] = nil, v, entry.Now()
	resp, _ := call["response"].(map[string]any)
	call["response_id"] = nilIfEmpty(entry.Str(resp["id"]))
	if id := r.Header.Get("x-receipt-id"); validReceiptID(id) {
		call["receipt_id"] = id
	}
	lookup := r.Header.Get("x-receipt-id")
	if lookup == "" && r.Header.Get("x-aci-version") != "" {
		lookup = entry.Str(resp["id"])
	}
	if lookup != "" {
		call["receipt"], call["receipt_error"] = c.receipt(lookup)
		call["upstream"] = UpstreamFromReceipt(call["receipt"])
	}
	call["provider"] = Provider(call)
	return call, nil
}

// Provider says who served a call and how that is known: from the signed receipt when there is
// one (Phala: the route it selected and whether the upstream was verified), else from the
// response's own provider field (OpenRouter names the provider it routed to), else only the
// endpoint the office sent the request to.
func Provider(call Call) map[string]any {
	if up, ok := call["upstream"].(map[string]any); ok {
		route, _ := up["route.selected"].(map[string]any)
		ver, _ := up["upstream.verified"].(map[string]any)
		return map[string]any{"name": nilIfEmpty(entry.Str(route["target_route_id"])), "from": "receipt",
			"model": nilIfEmpty(entry.Str(ver["model_id"])), "verified": nilIfEmpty(entry.Str(ver["result"]))}
	}
	if resp, ok := call["response"].(map[string]any); ok {
		if v := entry.Str(resp["provider"]); v != "" {
			return map[string]any{"name": v, "from": "response", "model": nilIfEmpty(entry.Str(resp["model"])),
				"verified": nil}
		}
	}
	host := entry.Str(call["base_url"])
	if u, err := url.Parse(host); err == nil && u.Host != "" {
		host = u.Host
	}
	return map[string]any{"name": nilIfEmpty(host), "from": "endpoint", "model": nil, "verified": nil}
}

// ReceiptStatus says what happened to a call's receipt: "fetched" (stored in the call record,
// not verified here), "fetch failed", or "not offered" (the provider sent no receipt id).
func ReceiptStatus(call Call) string {
	switch {
	case call["receipt"] != nil:
		return "fetched"
	case call["receipt_error"] != nil:
		return "fetch failed"
	}
	return "not offered"
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// UpstreamFromReceipt says which serving route answered, from the receipt's event log
// (route.selected / upstream.verified).
func UpstreamFromReceipt(receipt any) any {
	rm, ok := receipt.(map[string]any)
	if !ok {
		return nil
	}
	out := map[string]any{}
	events, _ := rm["event_log"].([]any)
	for _, ev := range events {
		em, _ := ev.(map[string]any)
		kind := entry.Str(em["type"])
		if kind == "" {
			kind = entry.Str(em["event"])
		}
		if kind == "" {
			kind = entry.Str(em["name"])
		}
		if kind == "route.selected" || kind == "upstream.verified" {
			rest := map[string]any{}
			for k, v := range em {
				if k != "type" && k != "event" && k != "name" {
					rest[k] = v
				}
			}
			out[kind] = rest
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ExtractOutput pulls answer and thinking text out of a chat completion. Some hosted responses
// put thinking inside content (<think>...</think>) instead of reasoning_content, so split it out
// when that happens. The raw response is kept in model_call too.
func ExtractOutput(response any) map[string]any {
	rm, _ := response.(map[string]any)
	choices, _ := rm["choices"].([]any)
	var msg map[string]any
	if len(choices) > 0 {
		c0, _ := choices[0].(map[string]any)
		msg, _ = c0["message"].(map[string]any)
	}
	content := entry.Str(msg["content"])
	reasoning := entry.Str(msg["reasoning_content"])
	if reasoning == "" {
		reasoning = entry.Str(msg["reasoning"])
	}
	if reasoning == "" && strings.Contains(content, "</think>") {
		head, tail, _ := strings.Cut(content, "</think>")
		reasoning = strings.TrimSpace(strings.Replace(head, "<think>", "", 1))
		content = strings.TrimSpace(tail)
	}
	return map[string]any{"content": content, "reasoning": reasoning}
}

// Classify while we still have the private body. A possible answer or
// receipt makes even an availability error unsafe to retry via a relay.
func availabilityRefusal(r *http.Response, v any) bool {
	if (r.StatusCode != 429 && r.StatusCode != 503) || len(r.Header.Values("x-receipt-id")) != 0 || len(r.Header.Values("x-aci-version")) != 0 {
		return false
	}
	body, ok := v.(map[string]any)
	if !ok || len(body) > 1 {
		return false
	}
	if len(body) == 0 {
		return true
	}
	switch detail := body["error"].(type) {
	case string:
		return detail != ""
	case map[string]any:
		if entry.Str(detail["message"]) == "" {
			return false
		}
		for k, v := range detail {
			switch k {
			case "message", "type", "param", "code":
				switch v.(type) {
				case nil, string, float64:
				default:
					return false
				}
			default:
				return false
			}
		}
		return true
	default:
		return false
	}
}
