// Package increase is a small client for Increase's banking API (increase.com), sandbox only for
// now: New refuses any other host, so no code path here can move real money until that check is
// changed on purpose.
package increase

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const Sandbox = "https://sandbox.increase.com"

type Client struct {
	base string
	key  string
	http *http.Client
}

func New(base, key string, hc *http.Client) (*Client, error) {
	base = strings.TrimRight(base, "/")
	if base != Sandbox && !strings.HasPrefix(base, "http://127.0.0.1:") { // the second is for tests
		return nil, fmt.Errorf("increase: only the sandbox (%s) is allowed, got %s", Sandbox, base)
	}
	if key == "" {
		return nil, fmt.Errorf("increase: no API key")
	}
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	return &Client{base: base, key: key, http: hc}, nil
}

func (c *Client) Host() string { u, _ := url.Parse(c.base); return u.Host }

// Error is an API error; Status and Body say what Increase answered.
type Error struct {
	Status int
	Body   string
}

func (e *Error) Error() string { return fmt.Sprintf("increase: HTTP %d: %.300s", e.Status, e.Body) }

func (c *Client) do(method, path string, q url.Values, body any, idem string) (map[string]any, error) {
	u := c.base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, u, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.key)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if idem != "" {
		req.Header.Set("Idempotency-Key", idem)
	}
	r, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if r.StatusCode/100 != 2 {
		return nil, &Error{r.StatusCode, string(raw)}
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("increase: response is not JSON: %w", err)
	}
	return out, nil
}

func pick(m map[string]any, keys ...string) map[string]any {
	out := map[string]any{}
	for _, k := range keys {
		if v, ok := m[k]; ok {
			out[k] = v
		}
	}
	return out
}

func list(out map[string]any, keys ...string) []any {
	data, _ := out["data"].([]any)
	res := []any{}
	for _, d := range data {
		if m, ok := d.(map[string]any); ok {
			res = append(res, pick(m, keys...))
		}
	}
	return res
}

func validID(id string) error {
	if id == "" || len(id) > 100 || strings.ContainsAny(id, "/?#%\\ ") {
		return fmt.Errorf("bad id %q", id)
	}
	return nil
}

func (c *Client) Accounts() ([]any, error) {
	out, err := c.do("GET", "/accounts", url.Values{"limit": {"100"}}, nil, "")
	if err != nil {
		return nil, err
	}
	return list(out, "id", "name", "status", "currency", "created_at"), nil
}

func (c *Client) Balance(accountID string) (map[string]any, error) {
	if err := validID(accountID); err != nil {
		return nil, err
	}
	out, err := c.do("GET", "/accounts/"+accountID+"/balance", nil, nil, "")
	if err != nil {
		return nil, err
	}
	return pick(out, "account_id", "current_balance", "available_balance"), nil
}

func (c *Client) Transactions(accountID string, limit int) ([]any, error) {
	if err := validID(accountID); err != nil {
		return nil, err
	}
	if limit < 1 || limit > 50 {
		limit = 20
	}
	out, err := c.do("GET", "/transactions", url.Values{"account_id": {accountID}, "limit": {strconv.Itoa(limit)}}, nil, "")
	if err != nil {
		return nil, err
	}
	return list(out, "id", "amount", "currency", "description", "created_at", "route_type"), nil
}

// Transfer moves amountCents between two accounts of this group. idem makes a retry harmless.
func (c *Client) Transfer(from, to string, amountCents int64, description, idem string) (map[string]any, error) {
	if err := validID(from); err != nil {
		return nil, err
	}
	if err := validID(to); err != nil {
		return nil, err
	}
	out, err := c.do("POST", "/account_transfers", nil, map[string]any{"account_id": from,
		"destination_account_id": to, "amount": amountCents, "description": description}, idem)
	if err != nil {
		return nil, err
	}
	return pick(out, "id", "status", "amount", "account_id", "destination_account_id", "description", "created_at"), nil
}
