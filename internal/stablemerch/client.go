// Package stablemerch talks to StableMerch (stablemerch.dev), a print-on-demand service that
// needs no account: the caller signs in with a wallet (x402 Sign-In-With-X) and pays per order
// in USDC. Behind it, StableMerch builds a real Printify product and a manual-approval order.
//
// This client covers the free steps only: the catalog, drafts (an unpaid product and preview),
// and preparing an unpaid order. Committing a draft, the one paid step, is deliberately absent.
package stablemerch

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/internal/eth"
)

// Base is StableMerch's address.
const Base = "https://stablemerch.dev"

type Client struct {
	Base     string
	HTTP     *http.Client
	Identity *eth.Account // signs in; holds no money
}

func New(base string, identity *eth.Account) (*Client, error) {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("stablemerch base %q is not a URL", base)
	}
	if identity == nil {
		return nil, fmt.Errorf("stablemerch needs a sign-in account")
	}
	return &Client{Base: strings.TrimRight(base, "/"), HTTP: &http.Client{Timeout: 60 * time.Second}, Identity: identity}, nil
}

func (c *Client) Host() string { u, _ := url.Parse(c.Base); return u.Host }

// Error is a non-success answer from StableMerch.
type Error struct {
	Status int
	Code   string
	Body   string
}

func (e *Error) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("stablemerch %d %s: %s", e.Status, e.Code, e.Body)
	}
	return fmt.Sprintf("stablemerch %d: %s", e.Status, e.Body)
}

// challenge reads a SIWX challenge from a 402: the PAYMENT-REQUIRED header (base64 JSON), else
// the body.
func challenge(h http.Header, body []byte) (*Challenge, error) {
	var pr struct {
		Extensions map[string]json.RawMessage `json:"extensions"`
	}
	if v := h.Get("PAYMENT-REQUIRED"); v != "" {
		if b, err := base64.StdEncoding.DecodeString(v); err == nil {
			json.Unmarshal(b, &pr)
		}
	}
	if pr.Extensions == nil {
		json.Unmarshal(body, &pr)
	}
	raw, ok := pr.Extensions["sign-in-with-x"]
	if !ok {
		return nil, fmt.Errorf("402 without a sign-in challenge")
	}
	var c Challenge
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("sign-in challenge: %w", err)
	}
	return &c, nil
}

// do sends one request, signing in when the server asks, and decodes a JSON answer into out.
func (c *Client) do(method, path string, body any, out any) error {
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return err
		}
	}
	full := c.Base + path
	send := func(siwx string) (*http.Response, []byte, error) {
		req, err := http.NewRequest(method, full, bytes.NewReader(payload))
		if err != nil {
			return nil, nil, err
		}
		req.Header.Set("Accept", "application/json")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if siwx != "" {
			req.Header.Set(HeaderSIWX, siwx)
		}
		resp, err := c.HTTP.Do(req)
		if err != nil {
			return nil, nil, err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		return resp, b, err
	}
	resp, b, err := send("")
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusPaymentRequired {
		ch, err := challenge(resp.Header, b)
		if err != nil {
			return &Error{Status: resp.StatusCode, Body: short(b)}
		}
		signed, err := Sign(*ch, c.Identity, full)
		if err != nil {
			return err
		}
		if resp, b, err = send(signed); err != nil {
			return err
		}
	}
	if resp.StatusCode/100 != 2 {
		e := &Error{Status: resp.StatusCode, Body: short(b)}
		if strings.Contains(resp.Header.Get("Content-Type"), "text/html") {
			e.Body = "an HTML page, not the API (Vercel's security checkpoint: " + resp.Header.Get("X-Vercel-Mitigated") + ")"
		}
		var ej struct {
			Code  string `json:"code"`
			Error any    `json:"error"`
		}
		if json.Unmarshal(b, &ej) == nil {
			if ej.Code != "" {
				e.Code = ej.Code
			} else if m, ok := ej.Error.(map[string]any); ok {
				if s, ok := m["code"].(string); ok {
					e.Code = s
				}
			}
		}
		return e
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(b, out)
}

func short(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 600 {
		s = s[:600] + "…"
	}
	return s
}

// Catalog lists the products StableMerch prints.
func (c *Client) Catalog() (map[string]any, error) {
	var out map[string]any
	return out, c.do("GET", "/api/catalog", nil, &out)
}

// DraftRequest creates an unpaid product and preview. ClientRequestID makes a retry find the
// same draft instead of making a second.
type DraftRequest struct {
	ClientRequestID string `json:"client_request_id"`
	ProductSlug     string `json:"product_slug"`
	ImageURL        string `json:"image_url"`
	Size            string `json:"size,omitempty"`
	Color           string `json:"color,omitempty"`
	Placement       string `json:"placement,omitempty"`
	Quantity        int    `json:"quantity,omitempty"`
}

func (c *Client) CreateDraft(r DraftRequest) (map[string]any, error) {
	var out map[string]any
	return out, c.do("POST", "/api/drafts", r, &out)
}

func (c *Client) Draft(id string) (map[string]any, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	var out map[string]any
	return out, c.do("GET", "/api/drafts/"+id, nil, &out)
}

func (c *Client) Drafts(page int) (map[string]any, error) {
	if page < 1 {
		page = 1
	}
	var out map[string]any
	return out, c.do("GET", fmt.Sprintf("/api/drafts?page=%d&per_page=20", page), nil, &out)
}

// Retry asks StableMerch to retry a draft that failed in a retryable way.
func (c *Client) Retry(id string) (map[string]any, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	var out map[string]any
	return out, c.do("POST", "/api/drafts/"+id+"/retry", map[string]any{}, &out)
}

func (c *Client) Cancel(id string) (map[string]any, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	var out map[string]any
	return out, c.do("POST", "/api/drafts/"+id+"/cancel", map[string]any{}, &out)
}

// Destination is where an order ships.
type Destination struct {
	FullName        string `json:"full_name"`
	StreetAddress   string `json:"street_address"`
	ExtendedAddress string `json:"extended_address,omitempty"`
	Locality        string `json:"address_locality"`
	Region          string `json:"address_region"`
	PostalCode      string `json:"postal_code"`
	Country         string `json:"address_country"`
	Phone           string `json:"phone_number,omitempty"`
}

// PrepareOrder makes the draft's unpaid Printify order, shipping to d. Nothing is charged; the
// order waits for a commit this client cannot make.
func (c *Client) PrepareOrder(id string, d Destination) (map[string]any, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	dest := map[string]any{"id": "ship-to"}
	b, _ := json.Marshal(d)
	json.Unmarshal(b, &dest)
	body := map[string]any{"draft_id": id, "fulfillment": map[string]any{
		"methods": []any{map[string]any{"destinations": []any{dest}}}}}
	var out map[string]any
	return out, c.do("POST", "/api/drafts/"+id+"/prepare-order", body, &out)
}

func checkID(id string) error {
	if id == "" || len(id) > 128 || strings.ContainsAny(id, "/?#% ") {
		return fmt.Errorf("draft id %q is not valid", id)
	}
	return nil
}
