// Package printify is a small client for Printify's API v1 (api.printify.com/v1): the catalog,
// image uploads, products (with their mockups), shipping costs and orders. Sending an order to
// production is exercised only through an isolated staging transport.
package printify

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

const Base = "https://api.printify.com"

type Client struct {
	Base  string
	Token string
	Shop  string
	HTTP  *http.Client
}

func New(base, token, shop string) (*Client, error) {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("printify base %q is not a URL", base)
	}
	if token == "" {
		return nil, fmt.Errorf("printify needs an API token")
	}
	return &Client{Base: strings.TrimRight(base, "/"), Token: token, Shop: shop,
		HTTP: &http.Client{Timeout: 90 * time.Second}}, nil
}

func (c *Client) Host() string { u, _ := url.Parse(c.Base); return u.Host }

type Error struct {
	Status  int
	Message string
}

func (e *Error) Error() string { return fmt.Sprintf("printify %d: %s", e.Status, e.Message) }

type M = map[string]any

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
	req.Header.Set("User-Agent", "coeternal-director-office")
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		msg := strings.TrimSpace(string(b))
		var ej struct {
			Message string `json:"message"`
			Error   string `json:"error"`
			Errors  any    `json:"errors"`
		}
		if json.Unmarshal(b, &ej) == nil && (ej.Message != "" || ej.Error != "") {
			msg = strings.TrimSpace(ej.Message + " " + ej.Error)
			if ej.Errors != nil {
				e, _ := json.Marshal(ej.Errors)
				msg += " " + string(e)
			}
		}
		if len(msg) > 600 {
			msg = msg[:600] + "…"
		}
		return &Error{Status: resp.StatusCode, Message: msg}
	}
	if out == nil || len(b) == 0 {
		return nil
	}
	return json.Unmarshal(b, out)
}

func (c *Client) Shops() ([]any, error) {
	var out []any
	return out, c.do("GET", "/v1/shops.json", nil, &out)
}

func (c *Client) Blueprints() ([]any, error) {
	var out []any
	return out, c.do("GET", "/v1/catalog/blueprints.json", nil, &out)
}

func (c *Client) Blueprint(id int64) (M, error) {
	var out M
	return out, c.do("GET", fmt.Sprintf("/v1/catalog/blueprints/%d.json", id), nil, &out)
}

func (c *Client) PrintProviders(blueprint int64) ([]any, error) {
	var out []any
	return out, c.do("GET", fmt.Sprintf("/v1/catalog/blueprints/%d/print_providers.json", blueprint), nil, &out)
}

func (c *Client) Variants(blueprint, provider int64) (M, error) {
	var out M
	return out, c.do("GET", fmt.Sprintf("/v1/catalog/blueprints/%d/print_providers/%d/variants.json", blueprint, provider), nil, &out)
}

// UploadImage adds an image to the account's media library from base64 contents.
func (c *Client) UploadImage(fileName, base64Contents string) (M, error) {
	var out M
	return out, c.do("POST", "/v1/uploads/images.json", M{"file_name": fileName, "contents": base64Contents}, &out)
}

// ProductRequest makes an unpublished product: one image on one position, on chosen variants.
type ProductRequest struct {
	Title, Description string
	Blueprint          int64
	Provider           int64
	VariantIDs         []int64
	PriceCents         int64
	Position           string
	ImageID            string
}

func (c *Client) CreateProduct(r ProductRequest) (M, error) {
	vars := make([]any, len(r.VariantIDs))
	ids := make([]any, len(r.VariantIDs))
	for i, v := range r.VariantIDs {
		vars[i] = M{"id": v, "price": r.PriceCents, "is_enabled": true}
		ids[i] = v
	}
	body := M{"title": r.Title, "description": r.Description, "blueprint_id": r.Blueprint,
		"print_provider_id": r.Provider, "variants": vars,
		"print_areas": []any{M{"variant_ids": ids, "placeholders": []any{M{"position": r.Position,
			"images": []any{M{"id": r.ImageID, "x": 0.5, "y": 0.5, "scale": 1, "angle": 0}}}}}}}
	var out M
	return out, c.do("POST", "/v1/shops/"+c.Shop+"/products.json", body, &out)
}

func (c *Client) Product(id string) (M, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	var out M
	return out, c.do("GET", "/v1/shops/"+c.Shop+"/products/"+id+".json", nil, &out)
}

func (c *Client) DeleteProduct(id string) error {
	if err := checkID(id); err != nil {
		return err
	}
	return c.do("DELETE", "/v1/shops/"+c.Shop+"/products/"+id+".json", nil, nil)
}

// Address is where an order ships, in Printify's fields.
type Address struct {
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
	Company   string `json:"company,omitempty"`
	Email     string `json:"email,omitempty"`
	Phone     string `json:"phone,omitempty"`
	Country   string `json:"country"`
	Region    string `json:"region,omitempty"`
	Address1  string `json:"address1"`
	Address2  string `json:"address2,omitempty"`
	City      string `json:"city"`
	Zip       string `json:"zip"`
}

type LineItem struct {
	ProductID string
	VariantID int64
	Quantity  int
}

func lines(its []LineItem) []any {
	out := make([]any, len(its))
	for i, it := range its {
		q := it.Quantity
		if q <= 0 {
			q = 1
		}
		out[i] = M{"product_id": it.ProductID, "variant_id": it.VariantID, "quantity": q}
	}
	return out
}

// ShippingCost quotes shipping, in cents per method.
func (c *Client) ShippingCost(a Address, its []LineItem) (M, error) {
	var out M
	return out, c.do("POST", "/v1/shops/"+c.Shop+"/orders/shipping.json", M{"line_items": lines(its), "address_to": a}, &out)
}

// CreateOrder submits an order. In a shop with manual approval it waits on hold, uncharged,
// until it is sent to production, which this client cannot do.
func (c *Client) CreateOrder(externalID, label string, a Address, its []LineItem) (M, error) {
	body := M{"external_id": externalID, "label": label, "line_items": lines(its), "shipping_method": 1,
		"send_shipping_notification": false, "address_to": a}
	var out M
	return out, c.do("POST", "/v1/shops/"+c.Shop+"/orders.json", body, &out)
}

func (c *Client) Order(id string) (M, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	var out M
	return out, c.do("GET", "/v1/shops/"+c.Shop+"/orders/"+id+".json", nil, &out)
}

// SendToProduction is bound only to the in-process rehearsal client by the office.
func (c *Client) SendToProduction(id string) error {
	if err := checkID(id); err != nil {
		return err
	}
	return c.do("POST", "/v1/shops/"+c.Shop+"/orders/"+id+"/send_to_production.json", nil, nil)
}

// CancelOrder cancels an order that has not been paid for.
func (c *Client) CancelOrder(id string) (M, error) {
	if err := checkID(id); err != nil {
		return nil, err
	}
	var out M
	return out, c.do("POST", "/v1/shops/"+c.Shop+"/orders/"+id+"/cancel.json", M{}, &out)
}

func checkID(id string) error {
	if id == "" || len(id) > 64 || strings.ContainsAny(id, "/?#% .") {
		return fmt.Errorf("id %q is not valid", id)
	}
	return nil
}

// OrderByExternalID reconciles submissions after a restart or an uncertain response.
func (c *Client) OrderByExternalID(ext string) (M, error) {
	var page struct {
		Data []M `json:"data"`
	}
	if err := c.do("GET", "/v1/shops/"+c.Shop+"/orders.json?external_id="+url.QueryEscape(ext), nil, &page); err != nil {
		return nil, err
	}
	for _, o := range page.Data {
		meta, _ := o["metadata"].(map[string]any)
		if meta["shop_order_id"] == ext {
			return o, nil
		}
	}
	return nil, nil
}
