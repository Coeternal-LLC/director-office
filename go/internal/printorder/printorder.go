// Package printorder places one print-on-demand order with Printify for a paid sale, by card or
// from a wallet, and says beforehand what one would cost. It only creates orders; in a shop set to manual order approval they wait on hold, uncharged, until
// a person or a later reviewed step sends them to production. It cannot send to production.
//
// It is deliberately small and separate from the Printify toolset (feature/printify-orders), which
// has not reached main; once both are on main this can move onto that client.
package printorder

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Base is the only host used outside tests.
const Base = "https://api.printify.com"

// Address is where a shirt ships.
type Address struct {
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
	Country   string `json:"country"`
	Region    string `json:"region,omitempty"`
	Address1  string `json:"address1"`
	Address2  string `json:"address2,omitempty"`
	City      string `json:"city"`
	Zip       string `json:"zip"`
}

// Client creates orders in one Printify shop.
type Client struct {
	base, token, shop string
	HTTP              *http.Client
}

// Error is an error answer from Printify.
type Error struct {
	Status  int
	Message string
}

func (e *Error) Error() string { return fmt.Sprintf("printify %d: %s", e.Status, e.Message) }

// ErrAnswer means Printify accepted the call but its answer made no sense; after CreateOrder, it
// may hold the order.
var ErrAnswer = errors.New("printorder: Printify's answer could not be read")

// ErrUnavailable means Printify does not offer that product or variant now.
var ErrUnavailable = errors.New("printorder: that product or variant is not available")

// Retryable says whether the same order may still go through later.
func (e *Error) Retryable() bool { return e.Status == 429 || e.Status >= 500 }

// New returns a client for one shop. With no shop id it asks Printify, and accepts the answer only
// when the token sees exactly one shop.
func New(token, shop string) (*Client, error) { return newClient(Base, token, shop) }

func newClient(base, token, shop string) (*Client, error) {
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return nil, errors.New("printorder: no Printify API token")
	}
	c := &Client{base: base, token: token, shop: shop, HTTP: &http.Client{Timeout: 60 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	if shop == "" {
		var shops []struct {
			ID int64 `json:"id"`
		}
		if err := c.do("GET", "/v1/shops.json", nil, &shops); err != nil {
			return nil, fmt.Errorf("printorder: listing shops: %w", err)
		}
		if len(shops) != 1 {
			return nil, fmt.Errorf("printorder: the token sees %d shops; set PRINTIFY_SHOP_ID", len(shops))
		}
		c.shop = fmt.Sprint(shops[0].ID)
	}
	if !validID(c.shop) {
		return nil, fmt.Errorf("printorder: shop id %q is not valid", c.shop)
	}
	return c, nil
}

// WithTestServer points a client at a local fake; tests only.
func WithTestServer(base, token, shop string) *Client {
	if !strings.HasPrefix(base, "http://127.0.0.1:") {
		panic("printorder: WithTestServer takes a local httptest URL only")
	}
	return &Client{base: base, token: token, shop: shop, HTTP: &http.Client{Timeout: 10 * time.Second}}
}

// Host is the host orders go to.
func (c *Client) Host() string {
	return strings.TrimPrefix(strings.TrimPrefix(c.base, "https://"), "http://")
}

func (c *Client) do(method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("User-Agent", "coeternal-director-office")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		var e struct {
			Message string `json:"message"`
			Error   string `json:"error"`
		}
		json.Unmarshal(raw, &e)
		msg := e.Message
		if msg == "" {
			msg = e.Error
		}
		if msg == "" {
			msg = http.StatusText(resp.StatusCode)
		}
		return &Error{Status: resp.StatusCode, Message: msg} // never the body itself: it can echo the address
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return ErrAnswer
	}
	return nil
}

// CreateOrder places one item for one address, with no shipping emails from Printify. externalID
// (at most 32 characters) names the sale, so the order can be found again in Printify.
func (c *Client) CreateOrder(externalID, label string, a Address, productID string, variantID int64) (string, error) {
	if externalID == "" || len(externalID) > 32 || !validID(productID) || variantID <= 0 {
		return "", errors.New("printorder: order needs an external id of at most 32 characters, a product and a variant")
	}
	if a.FirstName == "" || a.Address1 == "" || a.City == "" || a.Zip == "" || a.Country == "" {
		return "", errors.New("printorder: the address is incomplete")
	}
	body := map[string]any{"external_id": externalID, "label": label, "shipping_method": 1,
		"send_shipping_notification": false, "address_to": a,
		"line_items": []any{map[string]any{"product_id": productID, "variant_id": variantID, "quantity": 1}}}
	var out struct {
		ID string `json:"id"`
	}
	if err := c.do("POST", "/v1/shops/"+c.shop+"/orders.json", body, &out); err != nil {
		return "", err
	}
	if !validID(out.ID) {
		return "", ErrAnswer
	}
	return out.ID, nil
}

// Cost is what one print order costs, in cents. A quote has no tax: Printify only says it once the
// order exists.
type Cost struct{ Item, Shipping, Tax int64 }

// Total is the whole cost.
func (c Cost) Total() int64 { return c.Item + c.Shipping + c.Tax }

// Quote is what one item costs to make and to ship to a by the standard method.
func (c *Client) Quote(a Address, productID string, variantID int64) (Cost, error) {
	if !validID(productID) || variantID <= 0 {
		return Cost{}, ErrUnavailable
	}
	var p struct {
		Variants []struct {
			ID        int64 `json:"id"`
			Cost      int64 `json:"cost"`
			Enabled   bool  `json:"is_enabled"`
			Available *bool `json:"is_available"`
		} `json:"variants"`
	}
	if err := c.do("GET", "/v1/shops/"+c.shop+"/products/"+productID+".json", nil, &p); err != nil {
		var pe *Error
		if errors.As(err, &pe) && pe.Status == http.StatusNotFound {
			return Cost{}, ErrUnavailable
		}
		return Cost{}, err
	}
	var q Cost
	for _, v := range p.Variants {
		if v.ID == variantID && v.Enabled && (v.Available == nil || *v.Available) {
			q.Item = v.Cost
		}
	}
	if q.Item <= 0 {
		return Cost{}, ErrUnavailable
	}
	var ship struct {
		Standard *int64 `json:"standard"`
	}
	if err := c.do("POST", "/v1/shops/"+c.shop+"/orders/shipping.json", map[string]any{"address_to": a,
		"line_items": []any{map[string]any{"product_id": productID, "variant_id": variantID, "quantity": 1}}}, &ship); err != nil {
		return Cost{}, err
	}
	if ship.Standard == nil || *ship.Standard < 0 {
		return Cost{}, ErrUnavailable
	}
	q.Shipping = *ship.Standard
	return q, nil
}

// Order reads an order back: its status and what it really costs.
func (c *Client) Order(id string) (status string, cost Cost, err error) {
	if !validID(id) {
		return "", Cost{}, fmt.Errorf("printorder: order id %q is not valid", id)
	}
	var o struct {
		Status   string `json:"status"`
		Shipping int64  `json:"total_shipping"`
		Tax      int64  `json:"total_tax"`
		Lines    []struct {
			Cost int64 `json:"cost"`
		} `json:"line_items"`
	}
	if err := c.do("GET", "/v1/shops/"+c.shop+"/orders/"+id+".json", nil, &o); err != nil {
		return "", Cost{}, err
	}
	cost = Cost{Shipping: o.Shipping, Tax: o.Tax}
	for _, l := range o.Lines {
		cost.Item += l.Cost
	}
	return o.Status, cost, nil
}

func validID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, r := range id {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}
