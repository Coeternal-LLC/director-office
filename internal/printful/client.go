// Package printful is a small client for Printful's API v2 (api.printful.com/v2): the catalog,
// shipping rates, cost estimates, mockups, and draft orders. Draft orders are not charged and not
// produced; confirming an order, which charges the account and starts production, is deliberately
// absent.
package printful

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const Base = "https://api.printful.com"

type Client struct {
	Base    string
	Token   string
	StoreID string // sent as X-PF-Store-Id when set (account-level tokens need it)
	HTTP    *http.Client
	Sleep   func(time.Duration) // for polling; tests replace it
}

func New(base, token, storeID string) (*Client, error) {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("printful base %q is not a URL", base)
	}
	if token == "" {
		return nil, fmt.Errorf("printful needs an API token")
	}
	return &Client{Base: strings.TrimRight(base, "/"), Token: token, StoreID: storeID,
		HTTP: &http.Client{Timeout: 60 * time.Second}, Sleep: time.Sleep}, nil
}

func (c *Client) Host() string { u, _ := url.Parse(c.Base); return u.Host }

// Error is a non-success answer.
type Error struct {
	Status  int
	Reason  string
	Message string
}

func (e *Error) Error() string {
	return fmt.Sprintf("printful %d %s: %s", e.Status, e.Reason, e.Message)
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
	req, err := http.NewRequest(method, c.Base+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.StoreID != "" {
		req.Header.Set("X-PF-Store-Id", c.StoreID)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		e := &Error{Status: resp.StatusCode}
		var ej struct {
			Error  struct{ Reason, Message string } `json:"error"`
			Type   string                           `json:"type"`
			Title  string                           `json:"title"`
			Detail string                           `json:"detail"`
		}
		if json.Unmarshal(b, &ej) == nil {
			e.Reason, e.Message = ej.Error.Reason, ej.Error.Message
			if e.Reason == "" {
				e.Reason, e.Message = ej.Title, ej.Detail
			}
		}
		if e.Message == "" {
			s := strings.TrimSpace(string(b))
			if len(s) > 400 {
				s = s[:400] + "…"
			}
			e.Message = s
		}
		return e
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(b, out)
}

type M = map[string]any

func (c *Client) Stores() (M, error) {
	var out M
	return out, c.do("GET", "/v2/stores", nil, &out)
}

func (c *Client) CatalogProducts(limit, offset int, categoryIDs string) (M, error) {
	q := url.Values{}
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	q.Set("limit", fmt.Sprint(limit))
	q.Set("offset", fmt.Sprint(max(offset, 0)))
	if categoryIDs != "" {
		q.Set("category_ids", categoryIDs)
	}
	var out M
	return out, c.do("GET", "/v2/catalog-products?"+q.Encode(), nil, &out)
}

func (c *Client) CatalogProduct(id int64) (M, error) {
	var out M
	return out, c.do("GET", fmt.Sprintf("/v2/catalog-products/%d", id), nil, &out)
}

func (c *Client) CatalogVariants(productID int64) (M, error) {
	var out M
	return out, c.do("GET", fmt.Sprintf("/v2/catalog-products/%d/catalog-variants?limit=100", productID), nil, &out)
}

// Recipient is where an order ships, in Printful's fields.
type Recipient struct {
	Name        string `json:"name"`
	Company     string `json:"company,omitempty"`
	Address1    string `json:"address1"`
	Address2    string `json:"address2,omitempty"`
	City        string `json:"city"`
	StateCode   string `json:"state_code,omitempty"`
	CountryCode string `json:"country_code"`
	Zip         string `json:"zip"`
	Phone       string `json:"phone,omitempty"`
	Email       string `json:"email,omitempty"`
}

// Item is one printed product: a catalog variant with one design on one placement.
type Item struct {
	CatalogVariantID int64
	Quantity         int
	Placement        string // "front", "back", ...
	Technique        string // "dtg", ...
	FileURL          string
	ExternalID       string
}

func (it Item) body() M {
	q := it.Quantity
	if q <= 0 {
		q = 1
	}
	b := M{"source": "catalog", "catalog_variant_id": it.CatalogVariantID, "quantity": q,
		"placements": []any{M{"placement": it.Placement, "technique": it.Technique,
			"layers": []any{M{"type": "file", "url": it.FileURL}}}}}
	if it.ExternalID != "" {
		b["external_id"] = it.ExternalID
	}
	return b
}

func items(its []Item) []any {
	out := make([]any, len(its))
	for i, it := range its {
		out[i] = it.body()
	}
	return out
}

// ShippingRates quotes shipping for items to r.
func (c *Client) ShippingRates(r Recipient, its []Item) (M, error) {
	var out M
	return out, c.do("POST", "/v2/shipping-rates", M{"recipient": r, "order_items": items(its), "currency": "USD"}, &out)
}

// poll waits for an asynchronous task (estimates, mockups) to finish, up to about a minute.
func (c *Client) poll(path string) (M, error) {
	var last M
	for i := 0; i < 12; i++ {
		c.Sleep(5 * time.Second)
		if err := c.do("GET", path, nil, &last); err != nil {
			return nil, err
		}
		status := ""
		if d, ok := last["data"].([]any); ok && len(d) > 0 {
			if t, ok := d[0].(map[string]any); ok {
				status, _ = t["status"].(string)
			}
		} else if d, ok := last["data"].(map[string]any); ok {
			status, _ = d["status"].(string)
		}
		if status != "" && status != "pending" {
			return last, nil
		}
	}
	return last, fmt.Errorf("still pending after a minute; ask again later")
}

func taskID(resp M) (string, error) {
	switch d := resp["data"].(type) {
	case map[string]any:
		if id := fmt.Sprint(d["id"]); id != "" && id != "<nil>" {
			return id, nil
		}
	case []any:
		if len(d) > 0 {
			if t, ok := d[0].(map[string]any); ok {
				return fmt.Sprint(t["id"]), nil
			}
		}
	}
	return "", fmt.Errorf("no task id in %v", resp)
}

// EstimateCosts asks what an order of its to r would cost (production, shipping, tax).
func (c *Client) EstimateCosts(r Recipient, its []Item) (M, error) {
	var created M
	if err := c.do("POST", "/v2/order-estimation-tasks", M{"recipient": r, "order_items": items(its)}, &created); err != nil {
		return nil, err
	}
	id, err := taskID(created)
	if err != nil {
		return nil, err
	}
	return c.poll("/v2/order-estimation-tasks?id=" + url.QueryEscape(id))
}

// Mockups renders preview images of a design on a product.
func (c *Client) Mockups(productID int64, variantIDs []int64, placement, technique, fileURL string) (M, error) {
	body := M{"format": "jpg", "products": []any{M{"source": "catalog", "catalog_product_id": productID,
		"catalog_variant_ids": variantIDs, "placements": []any{M{"placement": placement, "technique": technique,
			"layers": []any{M{"type": "file", "url": fileURL}}}}}}}
	var created M
	if err := c.do("POST", "/v2/mockup-tasks", body, &created); err != nil {
		return nil, err
	}
	id, err := taskID(created)
	if err != nil {
		return nil, err
	}
	return c.poll("/v2/mockup-tasks?id=" + url.QueryEscape(id))
}

// CreateDraftOrder makes an order in draft status: not charged, not produced.
func (c *Client) CreateDraftOrder(externalID string, r Recipient, its []Item) (M, error) {
	body := M{"recipient": r, "order_items": items(its), "shipping": "STANDARD"}
	if externalID != "" {
		body["external_id"] = externalID
	}
	var out M
	return out, c.do("POST", "/v2/orders", body, &out)
}

func (c *Client) Order(id string) (M, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	var out M
	return out, c.do("GET", "/v2/orders/"+id, nil, &out)
}

// DeleteDraftOrder deletes an order that is still a draft.
func (c *Client) DeleteDraftOrder(id string) error {
	if err := checkID(id); err != nil {
		return err
	}
	return c.do("DELETE", "/v2/orders/"+id, nil, nil)
}

func checkID(id string) error {
	if id == "" || len(id) > 64 || strings.ContainsAny(id, "/?#% .") {
		return fmt.Errorf("order id %q is not valid", id)
	}
	return nil
}
