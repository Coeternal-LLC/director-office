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

// CallError is a failed call; Call still holds everything known about it.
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

func (c *Client) do(method, url string, body []byte) (*http.Response, []byte, error) {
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
	const max = 64 << 20
	raw, err := io.ReadAll(io.LimitReader(r.Body, max+1))
	if len(raw) > max {
		return nil, nil, fmt.Errorf("oversized model response")
	}
	return r, raw, err
}

// receipt fetches the signed receipt. It can lag the response briefly, so retry a few times.
func (c *Client) receipt(id string) (any, any) {
	if !receiptSegment.MatchString(id) || id == "." || id == ".." {
		return nil, "invalid receipt identifier"
	}
	var lastErr string
	for _, wait := range c.receiptWaits {
		time.Sleep(wait)
		r, raw, err := c.do(http.MethodGet, c.url("/aci/receipts/"+id), nil)
		if err != nil {
			lastErr = "receipt request failed"
			continue
		}
		if r.StatusCode == http.StatusOK {
			if v, err := jcs.Decode(raw); err == nil {
				return v, nil
			} else {
				lastErr = "invalid receipt document"
				continue
			}
		}
		lastErr = fmt.Sprintf("HTTP %d", r.StatusCode)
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
	d := c.Describe()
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
		return nil, err
	}
	reqHash, err := jcs.Hash(plainBody)
	if err != nil {
		return nil, err
	}
	call := Call{}
	for k, v := range d {
		call[k] = v
	}
	for _, k := range []string{"finished_at", "http_status", "response", "response_id", "receipt_id", "receipt",
		"receipt_error", "upstream", "provider", "error"} {
		call[k] = nil
	}
	call["request_body"], call["request_sha256"], call["started_at"] = plainBody, reqHash, entry.Now()

	wire, err := jcs.Encode(plainBody)
	if err != nil {
		return nil, err
	}
	r, raw, err := c.do(http.MethodPost, c.url("/chat/completions"), wire)
	call["finished_at"] = entry.Now()
	if err != nil {
		msg := "model request failed"
		if c.restricted {
			msg = "restricted model request failed"
		}
		call["error"] = msg
		return call, &CallError{msg, call}
	}
	call["http_status"] = float64(r.StatusCode)
	// Failed responses may reflect private prompts or provider credentials.
	// Keep the HTTP status, never an error body or arbitrary header value.
	if r.StatusCode != http.StatusOK {
		call["error"] = fmt.Sprintf("HTTP %d", r.StatusCode)
		if c.restricted && availabilityRefusal(r, raw) {
			call["availability_refusal"] = true
		}
	} else if len(r.Header.Values("x-receipt-id")) > 1 || len(r.Header.Values("x-aci-version")) > 1 {
		call["error"] = "ambiguous receipt headers"
	} else if v, e := jcs.Decode(raw); e != nil {
		call["error"] = "invalid model response"
	} else {
		call["response"] = v
	}
	if msg, failed := call["error"].(string); failed {
		return call, &CallError{msg, call}
	}
	resp, _ := call["response"].(map[string]any)
	call["response_id"] = nilIfEmpty(entry.Str(resp["id"]))
	if id := r.Header.Get("x-receipt-id"); receiptSegment.MatchString(id) && id != "." && id != ".." {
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
func availabilityRefusal(r *http.Response, raw []byte) bool {
	if (r.StatusCode != 429 && r.StatusCode != 503) || len(r.Header.Values("x-receipt-id")) != 0 || len(r.Header.Values("x-aci-version")) != 0 {
		return false
	}
	v, err := jcs.Decode(raw)
	body, ok := v.(map[string]any)
	if err != nil || !ok || len(body) > 1 {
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
