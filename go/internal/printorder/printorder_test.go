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
