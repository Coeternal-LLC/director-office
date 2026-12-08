package printify

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Coeternal-LLC/director-office/internal/tools"
)

func envOf(m map[string]string) tools.Env { return func(k string) string { return m[k] } }

const ship = `{"name":"Test Person","address1":"1 Main St","city":"Lewes","state_code":"DE","country_code":"US","zip":"19958"}`

func TestSettings(t *testing.T) {
	if ts, why, err := New(envOf(nil)); ts != nil || why == "" || err != nil {
		t.Fatal("off without a token")
	}
	ts, _, _ := New(envOf(map[string]string{"PRINTIFY_API_TOKEN": "k"}))
	for _, s := range ts.Specs() {
		if strings.Contains(s.Name, "production") || strings.Contains(s.Name, "publish") {
			t.Fatalf("a paid or public step is offered: %s", s.Name)
		}
	}
}

func TestRun(t *testing.T) {
	var last map[string]any
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer k" || r.Header.Get("User-Agent") == "" {
			w.WriteHeader(401)
			return
		}
		paths = append(paths, r.Method+" "+r.URL.Path)
		b, _ := io.ReadAll(r.Body)
		last = nil
		json.Unmarshal(b, &last)
		switch {
		case r.URL.Path == "/v1/shops.json":
			w.Write([]byte(`[{"id":555,"title":"Coeternal","sales_channel":"custom_integration"}]`))
		case r.URL.Path == "/v1/catalog/blueprints.json":
			w.Write([]byte(`[{"id":12,"title":"Unisex Jersey Short Sleeve Tee","brand":"Bella+Canvas","model":"3001"},{"id":68,"title":"Mug 11oz","brand":"Generic","model":"m"}]`))
		case r.URL.Path == "/v1/uploads/images.json":
			w.Write([]byte(`{"id":"img1","file_name":"x.png"}`))
		case r.URL.Path == "/v1/shops/555/products.json":
			w.Write([]byte(`{"id":"prod1","title":"T","variants":[{"id":18100,"is_enabled":true,"price":2500,"cost":1200},{"id":1,"is_enabled":false}],"images":[{"src":"https://images.printify.com/mockup.jpg","position":"front","is_default":true}]}`))
		case r.URL.Path == "/v1/shops/555/orders.json":
			if strings.Contains(string(b), `"zip":"00000"`) {
				w.WriteHeader(400)
				w.Write([]byte(`{"message":"Validation failed","errors":{"address_to":"1 Main St, Lewes not valid"}}`))
				return
			}
			w.Write([]byte(`{"id":"ord1"}`))
		case r.URL.Path == "/v1/shops/555/orders/shipping.json":
			w.Write([]byte(`{"standard":499,"express":999}`))
		default:
			w.WriteHeader(404)
			w.Write([]byte(`{"message":"not found"}`))
		}
	}))
	defer srv.Close()
	env := map[string]string{"PRINTIFY_API_TOKEN": "k", "PRINTIFY_BASE_URL": srv.URL, "TEST_SHIP_TO": ship}
	ts, _, err := New(envOf(env))
	if err != nil {
		t.Fatal(err)
	}
	p := ts.(*Printify)

	res, err := p.Run(tools.Call{Name: "printify_search_catalog", Args: map[string]any{"query": "unisex tee 3001"}})
	if err != nil || !strings.Contains(func() string { b, _ := json.Marshal(res.Output); return string(b) }(), "Jersey") {
		t.Fatal(res, err)
	}
	if _, err := p.Run(tools.Call{Name: "printify_create_product", Args: map[string]any{"title": "T", "blueprint_id": 12.0,
		"print_provider_id": 29.0, "variant_ids": []any{18100.0}, "price_cents": 2500.0, "design": "../x", "position": "front"}}); err == nil {
		t.Fatal("a design outside the company's must be refused")
	}
	res, err = p.Run(tools.Call{Name: "printify_create_product", Args: map[string]any{"title": "T", "blueprint_id": 12.0,
		"print_provider_id": 29.0, "variant_ids": []any{18100.0}, "price_cents": 2500.0, "design": "test-print", "position": "front"}})
	if err != nil {
		t.Fatal(err)
	}
	img := last["print_areas"].([]any)[0].(map[string]any)["placeholders"].([]any)[0].(map[string]any)["images"].([]any)[0].(map[string]any)
	if img["id"] != "img1" || last["blueprint_id"] != 12.0 {
		t.Fatal(last)
	}
	ob, _ := json.Marshal(res.Output)
	if !strings.Contains(string(ob), "mockup.jpg") || !strings.Contains(string(ob), "design_sha256") || strings.Contains(string(ob), `"id":1,`) {
		t.Fatal(string(ob))
	}

	args := map[string]any{"product_id": "prod1", "variant_id": 18100.0, "ship_to": "test"}
	if _, err := p.Run(tools.Call{Name: "printify_create_order", Args: args, IdempotencyKey: "abc"}); err == nil || !strings.Contains(err.Error(), "manual order approval") {
		t.Fatal("orders must be off until manual approval is confirmed:", err)
	}
	env["PRINTIFY_MANUAL_APPROVAL"] = "on"
	ts, _, _ = New(envOf(env))
	p = ts.(*Printify)
	res, err = p.Run(tools.Call{Name: "printify_create_order", Args: args, IdempotencyKey: "abcdef0123456789abcdef0123456789"})
	if err != nil {
		t.Fatal(err)
	}
	if last["external_id"] != "coeternal-abcdef0123456789abcdef" || last["send_shipping_notification"] != false {
		t.Fatal(last)
	}
	if a := last["address_to"].(map[string]any); a["first_name"] != "Test" || a["region"] != "DE" {
		t.Fatal(a)
	}
	for _, s := range paths {
		if strings.Contains(s, "send_to_production") {
			t.Fatal("sent to production")
		}
	}
	if _, err := p.Run(tools.Call{Name: "printify_create_order", Args: map[string]any{"product_id": "prod1", "variant_id": 18100.0, "ship_to": "1 Main St"}}); err == nil {
		t.Fatal("the manager must not name an address")
	}
	p.ship.Zip = "00000"
	_, err = p.Run(tools.Call{Name: "printify_create_order", Args: args, IdempotencyKey: "x"})
	if err == nil || strings.Contains(err.Error(), "Main St") || strings.Contains(err.Error(), "Lewes") {
		t.Fatal(err)
	}
}
