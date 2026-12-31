// Package stripe is the office's small Stripe client: Checkout Sessions for card payments, prices
// for the catalog check, and webhook signature verification. It speaks the REST API directly (form
// encoded requests, JSON responses) so the office takes on no SDK dependency.
//
// Sandbox only: New refuses any key that is not a test key (sk_test_ or rk_test_), and every
// object read back must say livemode false. Selling for real money is its own reviewed change.
package stripe

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

const (
	// APIBase is the only host the client talks to outside tests.
	APIBase = "https://api.stripe.com"
	// APIVersion pins the response shapes this package reads.
	APIVersion = "2025-03-31.basil"
	// WebhookTolerance is how old a webhook signature's timestamp may be.
	WebhookTolerance = 5 * time.Minute
)

// Client calls Stripe with one restricted or secret test key.
type Client struct {
	key  string
	base string
	HTTP *http.Client
}

// New returns a client for key, which must be a test key.
func New(key string) (*Client, error) {
	if !IsTestKey(key) {
		return nil, errors.New("only Stripe test keys (sk_test_ or rk_test_) are accepted; live mode is its own reviewed change")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &Client{key: key, base: APIBase, HTTP: &http.Client{Transport: transport, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// IsTestKey says whether key is a Stripe test secret or restricted key.
func IsTestKey(key string) bool {
	return (strings.HasPrefix(key, "sk_test_") || strings.HasPrefix(key, "rk_test_")) && len(key) > 20 &&
		!strings.ContainsAny(key, " \t\r\n")
}

// Error is an error response from Stripe.
type Error struct {
	Status  int
	Type    string `json:"type"`
	Code    string `json:"code"`
	Message string `json:"message"`
	Param   string `json:"param"`
}

func (e *Error) Error() string {
	return fmt.Sprintf("stripe %d %s %s: %s", e.Status, e.Type, e.Code, e.Message)
}

// Retryable says whether the same request, with the same idempotency key, may succeed later.
func (e *Error) Retryable() bool { return e.Status == 409 || e.Status == 429 || e.Status >= 500 }

func (c *Client) do(method, path string, form url.Values, idemKey string, out any) error {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, c.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.key)
	req.Header.Set("Stripe-Version", APIVersion)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if idemKey != "" {
		req.GetBody = nil
		req.Close = true
		req.Header.Set("Idempotency-Key", idemKey)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20+1))
	if err != nil {
		return err
	}
	if len(raw) > 4<<20 {
		return errors.New("stripe response too large")
	}
	if resp.StatusCode/100 != 2 {
		var env struct {
			Error *Error `json:"error"`
		}
		if json.Unmarshal(raw, &env) != nil || env.Error == nil {
			return &Error{Status: resp.StatusCode, Message: http.StatusText(resp.StatusCode)}
		}
		env.Error.Status = resp.StatusCode
		return env.Error
	}
	parsed, err := jcs.Decode(raw)
	if err != nil {
		return errors.New("invalid Stripe response")
	}
	if strings.HasPrefix(path, "/v1/checkout/sessions") || strings.HasPrefix(path, "/v1/prices/") {
		o, _ := parsed.(object)
		if o["livemode"] != false {
			return mismatch
		}
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("stripe: decoding %s %s: %w", method, path, err)
	}
	return nil
}

// Price is the part of a Stripe Price the office checks.
type Price struct {
	ID         string            `json:"id"`
	Active     bool              `json:"active"`
	Currency   string            `json:"currency"`
	UnitAmount int64             `json:"unit_amount"`
	Type       string            `json:"type"`
	Livemode   bool              `json:"livemode"`
	Product    string            `json:"product"`
	Metadata   map[string]string `json:"metadata"`
}

// GetPrice retrieves a price.
func (c *Client) GetPrice(id string) (*Price, error) {
	if !validID(id, "price_") {
		return nil, fmt.Errorf("stripe: %q is not a price id", id)
	}
	var p Price
	if err := c.do("GET", "/v1/prices/"+id, nil, "", &p); err != nil {
		return nil, err
	}
	if p.Livemode {
		return nil, errors.New("stripe: price is in live mode")
	}
	return &p, nil
}

// CheckoutParams is one Checkout Session for one item.
type CheckoutParams struct {
	OrderID       string // ours: client_reference_id and metadata order_id
	PriceID       string
	SuccessURL    string // Stripe appends nothing; include the order id yourself
	CancelURL     string
	ShippingRates []string // shipping_rate ids offered at checkout; may be empty
	ExpiresAt     time.Time
}

// Form is the request body: hosted Checkout, one item, card wallets as Stripe chooses, Stripe Tax
// on, US shipping addresses collected.
func (p CheckoutParams) Form() url.Values {
	f := url.Values{}
	f.Set("mode", "payment")
	f.Set("line_items[0][price]", p.PriceID)
	f.Set("line_items[0][quantity]", "1")
	f.Set("success_url", p.SuccessURL)
	f.Set("cancel_url", p.CancelURL)
	f.Set("client_reference_id", p.OrderID)
	f.Set("metadata[order_id]", p.OrderID)
	f.Set("payment_intent_data[metadata][order_id]", p.OrderID)
	f.Set("automatic_tax[enabled]", "true")
	f.Set("shipping_address_collection[allowed_countries][0]", "US")
	f.Set("billing_address_collection", "auto")
	for i, r := range p.ShippingRates {
		f.Set(fmt.Sprintf("shipping_options[%d][shipping_rate]", i), r)
	}
	if !p.ExpiresAt.IsZero() {
		f.Set("expires_at", strconv.FormatInt(p.ExpiresAt.Unix(), 10))
	}
	return f
}

// Address is a postal address as Stripe returns it.
type Address struct {
	Line1      string `json:"line1"`
	Line2      string `json:"line2"`
	City       string `json:"city"`
	State      string `json:"state"`
	PostalCode string `json:"postal_code"`
	Country    string `json:"country"`
}

// Session is the part of a Checkout Session the office reads.
type Session struct {
	ID                string            `json:"id"`
	URL               string            `json:"url"`
	Status            string            `json:"status"`         // open, complete, expired
	PaymentStatus     string            `json:"payment_status"` // paid, unpaid, no_payment_required
	ClientReferenceID string            `json:"client_reference_id"`
	Metadata          map[string]string `json:"metadata"`
	Currency          string            `json:"currency"`
	AmountSubtotal    int64             `json:"amount_subtotal"`
	AmountTotal       int64             `json:"amount_total"`
	TotalDetails      struct {
		AmountTax      int64 `json:"amount_tax"`
		AmountShipping int64 `json:"amount_shipping"`
	} `json:"total_details"`
	PaymentIntent   string `json:"payment_intent"`
	Livemode        bool   `json:"livemode"`
	ExpiresAt       int64  `json:"expires_at"`
	CustomerDetails *struct {
		Email   string   `json:"email"`
		Name    string   `json:"name"`
		Phone   string   `json:"phone"`
		Address *Address `json:"address"`
	} `json:"customer_details"`
	CollectedInformation *struct {
		ShippingDetails *struct {
			Name    string   `json:"name"`
			Address *Address `json:"address"`
		} `json:"shipping_details"`
	} `json:"collected_information"`
}

// OrderID is the office's order id carried on the session, when both places agree.
func (s *Session) OrderID() string {
	if s.Metadata["order_id"] != "" && s.Metadata["order_id"] == s.ClientReferenceID {
		return s.ClientReferenceID
	}
	return ""
}

// CreateCheckoutSession opens a hosted Checkout Session. idemKey makes a retried call return the
// same session.
func (c *Client) CreateCheckoutSession(p CheckoutParams, idemKey string) (*Session, error) {
	if p.OrderID == "" || !validID(p.PriceID, "price_") || p.SuccessURL == "" || p.CancelURL == "" {
		return nil, errors.New("stripe: checkout needs an order id, a price id and both return urls")
	}
	if idemKey == "" {
		return nil, errors.New("stripe: checkout needs an idempotency key")
	}
	var s Session
	if err := c.do("POST", "/v1/checkout/sessions", p.Form(), idemKey, &s); err != nil {
		return nil, err
	}
	if s.Livemode {
		return nil, errors.New("stripe: session is in live mode")
	}
	return &s, nil
}

// GetCheckoutSession retrieves a session as it is now.
func (c *Client) GetCheckoutSession(id string) (*Session, error) {
	if !validID(id, "cs_") {
		return nil, fmt.Errorf("stripe: %q is not a checkout session id", id)
	}
	var s Session
	if err := c.do("GET", "/v1/checkout/sessions/"+id, nil, "", &s); err != nil {
		return nil, err
	}
	if s.Livemode {
		return nil, errors.New("stripe: session is in live mode")
	}
	return &s, nil
}

func validID(id, prefix string) bool {
	if !strings.HasPrefix(id, prefix) || len(id) <= len(prefix) || len(id) > 255 {
		return false
	}
	for _, r := range id {
		if !(r == '_' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return false
		}
	}
	return true
}

// Event is a webhook event, with its object left raw: handlers retrieve the object fresh by id
// rather than trusting the payload.
type Event struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Livemode bool   `json:"livemode"`
	Created  int64  `json:"created"`
	Data     struct {
		Object struct {
			ID     string `json:"id"`
			Object string `json:"object"`
		} `json:"object"`
	} `json:"data"`
}

// VerifyWebhook checks the Stripe-Signature header against the raw body with the endpoint's
// signing secret, and returns the event. It refuses stale timestamps and live-mode events.
func VerifyWebhook(payload []byte, header, secret string, now time.Time) (*Event, error) {
	if !strings.HasPrefix(secret, "whsec_") {
		return nil, errors.New("webhook signing secret is not set")
	}
	var ts int64
	var sigs [][]byte
	for _, part := range strings.Split(header, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		switch k {
		case "t":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return nil, errors.New("bad signature timestamp")
			}
			ts = n
		case "v1":
			b, err := hex.DecodeString(v)
			if err == nil && len(b) == sha256.Size {
				sigs = append(sigs, b)
			}
		}
	}
	if ts == 0 || len(sigs) == 0 {
		return nil, errors.New("no v1 signature")
	}
	if d := now.Sub(time.Unix(ts, 0)); d > WebhookTolerance || d < -WebhookTolerance {
		return nil, errors.New("signature timestamp outside tolerance")
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(ts, 10)))
	mac.Write([]byte("."))
	mac.Write(payload)
	want := mac.Sum(nil)
	match := false
	for _, s := range sigs {
		if hmac.Equal(s, want) {
			match = true
		}
	}
	if !match {
		return nil, errors.New("signature does not match")
	}
	parsed, err := jcs.Decode(payload)
	obj, _ := parsed.(object)
	if err != nil || obj["livemode"] != false {
		return nil, mismatch
	}
	var e Event
	if err := json.Unmarshal(payload, &e); err != nil {
		return nil, fmt.Errorf("decoding event: %w", err)
	}
	if e.Livemode {
		return nil, errors.New("live-mode event refused")
	}
	return &e, nil
}

// Sign makes a Stripe-Signature header for payload; tests use it to send events.
func Sign(payload []byte, secret string, t time.Time) string {
	mac := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(mac, "%d.", t.Unix())
	mac.Write(payload)
	return fmt.Sprintf("t=%d,v1=%s", t.Unix(), hex.EncodeToString(mac.Sum(nil)))
}

// WithTestServer points a client at a local fake Stripe (an httptest server); tests only. Any
// other host is refused, so the key can never be sent anywhere but Stripe or the local machine.
func (c *Client) WithTestServer(base string) *Client {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Port() == "" || u.User != nil || base != "http://"+u.Host {
		panic("stripe: WithTestServer takes a local httptest URL only")
	}
	cp := *c
	cp.base = strings.TrimRight(base, "/")
	return &cp
}
