package merchant

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/action"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/printify"
	"github.com/Coeternal-LLC/director-office/go/internal/storefront"
)

// Use the real operator ticket lifecycle with deterministic local IPC
// answers. The core signature, opening and payment checks run separately
// against the paired Rust binary in server.TestCommerceSignedStore.
func exercise(t *testing.T, s *service, q any, check func(action.Plan) bool, allow func() bool) (object, error) {
	t.Helper()
	body, err := json.Marshal(object{"adapter": "merchant", "mode": "reserve", "proof": object{}, "input": q})
	if err != nil {
		t.Fatal(err)
	}
	got, err := action.Execute(t.Context(), body, map[string]action.Handler{"merchant": s.handle}, func(op string, raw, out any) error {
		if op != "operation" {
			return denied
		}
		a := raw.(object)
		switch a["mode"] {
		case "reserve":
			plan := a["plan"].(action.Plan)
			if check != nil && !check(plan) {
				return denied
			}
			return json.Unmarshal([]byte(`{"permitted":true,"id":"reservation","seq":2}`), out)
		case "check":
			if allow != nil && !allow() {
				return denied
			}
		case "finish":
		default:
			return denied
		}
		return nil
	}, func(string) bool { return true })
	result, _ := got.(object)
	return result, err
}

func TestReviewedOrderAndUncertainResponse(t *testing.T) {
	order := strings.Repeat("b", 32)
	address := storefront.Address{FirstName: "Alex", LastName: "Test", Country: "US", Region: "MA", ZIP: "02116", Address1: "1 Test Lane", City: "Boston"}
	d := delivery{Item: "tee", Variant: 42, Address: address}
	var disclosures, sends, releases atomic.Int32
	var lose, changed atomic.Bool
	lose.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp := func(v any) {
			if err := json.NewEncoder(w).Encode(v); err != nil {
				t.Error(err)
			}
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/shops/12/products/tee.json":
			resp(object{"id": "tee", "variants": []any{object{"id": 42, "cost": 1200, "is_enabled": true, "is_available": true}}})
		case "POST /v1/shops/12/orders/shipping.json", "POST /v1/shops/12/orders.json":
			var body object
			if json.NewDecoder(r.Body).Decode(&body) != nil {
				t.Error("missing order body")
				return
			}
			a := body["address_to"].(object)
			if a["address1"] != address.Address1 || a["email"] != nil || a["phone"] != nil {
				t.Error("wrong disclosure")
			}
			lines := body["line_items"].([]any)
			line := lines[0].(object)
			if len(lines) != 1 || line["product_id"] != "tee" || line["quantity"] != float64(1) || line["variant_id"] != float64(42) {
				t.Error("changed item")
			}
			if strings.HasSuffix(r.URL.Path, "shipping.json") {
				disclosures.Add(1)
				resp(object{"standard": 500, "express": 999})
				return
			}
			if body["send_shipping_notification"] != false || body["external_id"] != order || body["shipping_method"] != float64(1) {
				t.Error("unreviewed print defaults")
			}
			sends.Add(1)
			if lose.Load() {
				w.Write([]byte(`{"id":`))
				return
			}
			resp(object{"id": "printer1"})
		case "GET /v1/shops/12/orders.json":
			if r.URL.Query().Get("external_id") != order {
				t.Error("wrong recovery lookup")
			}
			resp(object{"total": 1, "data": []any{object{"id": "printer1"}}})
		case "GET /v1/shops/12/orders/printer1.json":
			a := address
			if changed.Load() {
				a.Address1 = "2 Other Lane"
			}
			resp(object{"id": "printer1", "status": "on-hold", "metadata": object{"shop_order_id": order}, "address_to": a,
				"shipping_method": 1, "total_shipping": 500, "total_tax": 170,
				"line_items": []any{object{"status": "on-hold", "quantity": 1, "variant_id": 42, "product_id": "tee", "cost": 1200, "shipping_cost": 500}}})
		case "POST /v1/shops/12/orders/printer1/send_to_production.json":
			releases.Add(1)
			resp(object{"id": "printer1"})
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	printer, err := printify.New(srv.URL, "dummy", "12")
	if err != nil {
		t.Fatal(err)
	}
	s := &service{printer: printer, call: func(op string, input, out any) error {
		if op != "commerce" || input.(object)["order_id"] != order {
			return denied
		}
		*out.(*delivery) = d
		return nil
	}}
	q := request{Action: "quote", Order: order, Opening: json.RawMessage(`{"synthetic":true}`), Nonce: "quote"}
	if _, err := exercise(t, s, q, func(action.Plan) bool { return false }, nil); err == nil || disclosures.Load() != 0 {
		t.Fatal("unauthorized disclosure")
	}
	v, err := exercise(t, s, q, nil, nil)
	if err != nil || v["state"] != "recorded" || v["receipt"].(object)["standard_cents"] != 500 {
		t.Fatal("shipping estimate")
	}
	q.ItemCost = 1200
	ship := int64(500)
	q.Action, q.Quote, q.Manual, q.Proof, q.Settlement = "place", &ship, true, "synthetic", json.RawMessage(`{}`)
	key := ""
	check := func(p action.Plan) bool {
		if !digest.MatchString(p.Key) || p.Account != "12" || p.Company != "spirit" || p.Operation != "print_place" || p.Amount != 0 {
			t.Fatal("incorrect hold approval")
		}
		if key != "" && key != p.Key {
			t.Fatal("different obligation key on retry")
		}
		key = p.Key
		return true
	}
	v, err = exercise(t, s, q, check, func() bool { return disclosures.Load() < 2 })
	if err != nil || v["state"] != "unknown" || sends.Load() != 0 {
		t.Fatal("withdrawal while quoting")
	}
	v, err = exercise(t, s, q, check, nil)
	if err != nil || v["state"] != "unknown" || sends.Load() != 1 {
		t.Fatal("lost answer must not be retried")
	}
	q.Action = "inspect"
	v, err = exercise(t, s, q, nil, nil)
	if err != nil || v["state"] != "recorded" || v["receipt"].(object)["charge_cents"] != int64(1870) || sends.Load() != 1 {
		t.Fatal("unconfirmed readback")
	}
	q.Snapshot = v["receipt"].(object)["snapshot_sha256"].(string)
	q.Action, q.HardCap, q.Max, q.Provider = "release", true, 1869, "printer1"
	v, err = exercise(t, s, q, nil, nil)
	if err != nil || v["state"] != "unknown" || releases.Load() != 0 {
		t.Fatal("release above cap")
	}
	changed.Store(true)
	q.Max = 1870
	v, err = exercise(t, s, q, nil, nil)
	if err != nil || v["state"] != "unknown" || releases.Load() != 0 {
		t.Fatal("changed delivery")
	}
	changed.Store(false)
	v, err = exercise(t, s, q, func(p action.Plan) bool {
		return p.Capability == "2.6" && p.Unit == "usd_cent" && p.Amount == 1870 && p.Key != key
	}, nil)
	if err != nil || v["state"] != "recorded" || v["receipt"].(object)["confirmation"] != "inspect" || releases.Load() != 1 {
		t.Fatal("expected submission only")
	}
}

func TestHoldInspection(t *testing.T) {
	line := object{"status": "on-hold", "cost": float64(1200), "shipping_cost": float64(500)}
	view := object{"line_items": []any{line}, "status": "on-hold", "total_shipping": float64(500), "total_tax": float64(170)}
	for _, field := range []string{"total_tax", "total_shipping", "status", "line_items"} {
		x, _ := jcs.Plain(view)
		delete(x.(object), field)
		if _, _, ok := heldCost(x.(object)); ok {
			t.Fatal("missing cost or hold state", field)
		}
	}
	line["shipping_cost"] = float64(510)
	if _, _, ok := heldCost(view); ok {
		t.Fatal("contradictory shipping")
	}
}

func TestClosedVariant(t *testing.T) {
	d := delivery{Item: "tee", Variant: 42}
	item := object{"id": float64(42), "cost": float64(1200), "is_enabled": true, "is_available": true}
	for _, variants := range [][]any{nil, {nil}, {item, item}, {object{"id": float64(42), "cost": float64(1200), "is_enabled": false, "is_available": true}}, {object{"id": float64(42), "cost": float64(1200), "is_enabled": true, "is_available": false}}} {
		if _, ok := variantCost(object{"id": "tee", "variants": variants}, d); ok {
			t.Fatal("accepted invalid variant")
		}
	}
}

func TestCancellationNeedsMatchingReadback(t *testing.T) {
	order := strings.Repeat("c", 32)
	d := delivery{Item: "tee", Variant: 42, Address: storefront.Address{FirstName: "Alex", LastName: "Test", Country: "US", Region: "MA", ZIP: "02116", Address1: "1 Test Lane", City: "Boston"}}
	held := object{"id": "printer1", "status": "on-hold", "metadata": object{"shop_order_id": order}, "address_to": d.Address, "shipping_method": 1, "total_shipping": 500, "total_tax": 170,
		"line_items": []any{object{"status": "on-hold", "quantity": 1, "variant_id": 42, "product_id": "tee", "cost": 1200, "shipping_cost": 500}}}
	snapshot, _ := jcs.Hash(held)
	var requested, provider, cancelled atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/shops/12/orders/printer1.json":
			view, _ := jcs.Plain(held)
			if provider.Load() {
				view.(object)["status"] = "canceled"
			}
			_ = json.NewEncoder(w).Encode(view)
		case "POST /v1/shops/12/orders/printer1/cancel.json":
			if !requested.Load() || provider.Swap(true) {
				t.Error("unrecorded or repeated cancellation")
			}
			_, _ = w.Write([]byte("{}"))
		default:
			t.Error("unexpected provider call", r.URL.Path)
			w.WriteHeader(400)
		}
	}))
	defer srv.Close()
	printer, err := printify.New(srv.URL, "dummy", "12")
	if err != nil {
		t.Fatal(err)
	}
	s := &service{printer: printer, call: func(op string, v, out any) error {
		args := v.(object)
		if op != "commerce" || args["order_id"] != order || args["provider"] != "printer1" {
			return denied
		}
		*out.(*delivery) = d
		switch args["effect"] {
		case "cancel":
			if args["snapshot"] != snapshot || requested.Swap(true) {
				return denied
			}
		case "inspect":
			if requested.Load() {
				out.(*delivery).Pending = "printer1"
			}
		case "cancelled":
			if !provider.Load() || args["snapshot"] == snapshot {
				return denied
			}
			cancelled.Store(true)
		default:
			return denied
		}
		return nil
	}}
	q := request{Action: "cancel", Order: order, Opening: json.RawMessage(`{"synthetic":true}`), Provider: "printer1", Snapshot: snapshot}
	first, err := exercise(t, s, q, nil, nil)
	if err != nil || first["state"] != "recorded" || !provider.Load() || cancelled.Load() {
		t.Fatal("premature cancellation")
	}
	q.Action, q.Nonce = "inspect", "lookup"
	checked, err := exercise(t, s, q, nil, nil)
	if err != nil || checked["state"] != "recorded" || !cancelled.Load() {
		t.Fatal("missing cancellation readback")
	}
}
