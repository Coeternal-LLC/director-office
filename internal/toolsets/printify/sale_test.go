package printify

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	api "github.com/Coeternal-LLC/director-office/internal/printify"
	"github.com/Coeternal-LLC/director-office/internal/shop"
	"github.com/Coeternal-LLC/director-office/internal/tools"
)

func TestWalletSaleRecoversLostCreateResponse(t *testing.T) {
	created := 0
	prefix := "/v1/shops/123/"
	ext := "coeternal-abc"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == prefix+"products/mug.json":
			json.NewEncoder(w).Encode(map[string]any{"variants": []any{map[string]any{"id": 23, "is_enabled": true, "cost": 650}}})
		case r.URL.Path == prefix+"orders/shipping.json":
			json.NewEncoder(w).Encode(map[string]int{"standard": 400})
		case r.URL.Path == prefix+"orders.json" && r.Method == "GET":
			if r.URL.Query().Get("external_id") != ext {
				t.Error("missing order reconciliation filter")
			}
			var orders []any
			if created > 0 {
				orders = []any{map[string]any{"id": "vendorabc", "metadata": map[string]any{"shop_order_id": ext}, "total_tax": 0, "total_shipping": 400, "status": "on-hold", "line_items": []any{map[string]any{"cost": 650, "quantity": 1, "product_id": "mug", "variant_id": 23}}}}
			}
			json.NewEncoder(w).Encode(map[string]any{"data": orders})
		case r.URL.Path == prefix+"orders.json" && r.Method == "POST":
			var body map[string]any
			json.NewDecoder(r.Body).Decode(&body)
			if body["external_id"] != ext || body["send_shipping_notification"] != false {
				t.Errorf("incorrect order identity or notification setting")
			}
			created++
			http.Error(w, "response lost", 502)
		default:
			t.Error("unexpected vendor request", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	client, err := api.New(server.URL, "test-token", "123")
	if err != nil {
		t.Fatal(err)
	}
	vendor := &Printify{client: client, walletSale: true, manualOK: true, ship: &api.Address{Email: "buyer@example.invalid"}}
	prod := shop.Product{VendorID: "mug", Variant: 23}
	if _, err := vendor.EnsureHeld("abc", prod, *vendor.ship); err == nil {
		t.Fatal("reported a hold after an uncertain response")
	}
	if id, err := vendor.EnsureHeld("abc", prod, *vendor.ship); err != nil || id != "vendorabc" || created != 1 {
		t.Fatal("reconciliation", id, err, created)
	}
	for _, name := range []string{"printify_create_order", "printify_delete_product", "printify_cancel_order", "printify_send_to_production"} {
		if _, err := vendor.Run(tools.Call{Name: name}); err == nil {
			t.Fatal("manager used", name)
		}
	}
}
