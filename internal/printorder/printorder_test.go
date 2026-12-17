package printorder

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

var addr = Address{FirstName: "Ada", LastName: "Buyer", Country: "US", Region: "DC", Address1: "1 Main St", City: "Washington", Zip: "20001"}

func TestCreateOrder(t *testing.T) {
	var body map[string]any
	var path, auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, auth = r.URL.Path, r.Header.Get("Authorization")
		json.NewDecoder(r.Body).Decode(&body)
		w.Write([]byte(`{"id":"5a96f649b2439217d070f507"}`))
	}))
	defer srv.Close()
	c := WithTestServer(srv.URL, "tok", "123")
	id, err := c.CreateOrder("abc", "card co_abc", addr, "prod1", 42)
	if err != nil || id != "5a96f649b2439217d070f507" {
		t.Fatalf("%q %v", id, err)
	}
	if path != "/v1/shops/123/orders.json" || auth != "Bearer tok" || body["send_shipping_notification"] != false ||
		body["external_id"] != "abc" {
		t.Fatalf("%s %s %v", path, auth, body)
	}
	li := body["line_items"].([]any)[0].(map[string]any)
	if li["product_id"] != "prod1" || li["variant_id"] != float64(42) || li["quantity"] != float64(1) {
		t.Fatalf("line %v", li)
	}
	if _, ok := body["send_to_production"]; ok {
		t.Fatal("asked for production")
	}
	if _, err := c.CreateOrder(strings.Repeat("x", 33), "", addr, "prod1", 42); err == nil {
		t.Fatal("long external id accepted")
	}
	if _, err := c.CreateOrder("abc", "", Address{FirstName: "Ada"}, "prod1", 42); err == nil {
		t.Fatal("incomplete address accepted")
	}
}

func TestErrorsDoNotEchoTheBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(422)
		w.Write([]byte(`{"status":"error","message":"Validation failed.","errors":{"address_to.address1":"1 Main St is not valid"}}`))
	}))
	defer srv.Close()
	_, err := WithTestServer(srv.URL, "tok", "123").CreateOrder("abc", "", addr, "prod1", 42)
	pe, ok := err.(*Error)
	if !ok || pe.Status != 422 || pe.Retryable() || strings.Contains(err.Error(), "Main") {
		t.Fatalf("%v", err)
	}
}

func TestShopLookup(t *testing.T) {
	shops := `[{"id":7}]`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(shops)) }))
	defer srv.Close()
	c, err := newClient(srv.URL, "tok", "")
	if err != nil || c.shop != "7" {
		t.Fatalf("%v %v", c, err)
	}
	shops = `[{"id":7},{"id":8}]`
	if _, err := newClient(srv.URL, "tok", ""); err == nil {
		t.Fatal("two shops accepted")
	}
	if _, err := New("", "1"); err == nil {
		t.Fatal("no token accepted")
	}
}

func TestQuoteAndOrder(t *testing.T) {
	product := `{"variants":[{"id":42,"cost":1200,"is_enabled":true},{"id":43,"cost":900,"is_enabled":true,"is_available":false},{"id":44,"cost":900}]}`
	order := `{"id":"o1","status":"on-hold","total_shipping":499,"total_tax":170,"line_items":[{"cost":1200}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/shops/123/products/prod1.json":
			w.Write([]byte(product))
		case "POST /v1/shops/123/orders/shipping.json":
			w.Write([]byte(`{"standard":499,"express":999}`))
		case "GET /v1/shops/123/orders/o1.json":
			w.Write([]byte(order))
		case "POST /v1/shops/123/orders.json":
			w.Write([]byte(`{"id":`)) // cut off
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	c := WithTestServer(srv.URL, "tok", "123")
	if q, err := c.Quote(addr, "prod1", 42); err != nil || q != (Cost{Item: 1200, Shipping: 499}) || q.Total() != 1699 {
		t.Fatalf("%+v %v", q, err)
	}
	for _, v := range []int64{43, 44, 45, 0} { // unavailable, not enabled, unknown, invalid
		if _, err := c.Quote(addr, "prod1", v); err != ErrUnavailable {
			t.Fatalf("variant %d: %v", v, err)
		}
	}
	if _, err := c.Quote(addr, "gone", 42); err != ErrUnavailable {
		t.Fatal(err)
	}
	if st, cost, err := c.Order("o1"); err != nil || st != "on-hold" || cost != (Cost{1200, 499, 170}) {
		t.Fatalf("%q %+v %v", st, cost, err)
	}
	// Printify took the call but the answer is cut off: it may hold the order.
	if _, err := c.CreateOrder("abc", "", addr, "prod1", 42); err != ErrAnswer {
		t.Fatal(err)
	}
}
