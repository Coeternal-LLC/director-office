package printful

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/internal/entry"
	"github.com/Coeternal-LLC/director-office/internal/tools"
)

func envOf(m map[string]string) tools.Env { return func(k string) string { return m[k] } }

const ship = `{"name":"Test Person","address1":"1 Main St","city":"Lewes","state_code":"DE","country_code":"US","zip":"19958"}`

func TestSettings(t *testing.T) {
	if ts, why, err := New(envOf(nil)); ts != nil || why == "" || err != nil {
		t.Fatal("off without a key")
	}
	if _, _, err := New(envOf(map[string]string{"PRINTFUL_API_KEY": "k", "TEST_SHIP_TO": `{"name":"x"}`})); err == nil {
		t.Fatal("an incomplete address must be refused")
	}
	ts, _, _ := New(envOf(map[string]string{"PRINTFUL_API_KEY": "k"}))
	for _, s := range ts.Specs() {
		if strings.Contains(s.Name, "confirm") {
			t.Fatal("confirming (paying) must not be offered")
		}
	}
}

func TestRun(t *testing.T) {
	var seen []string
	var lastBody map[string]any
	orderStatus := "draft"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer k" {
			w.WriteHeader(401)
			return
		}
		seen = append(seen, r.Method+" "+r.URL.Path+" store="+r.Header.Get("X-PF-Store-Id"))
		b, _ := io.ReadAll(r.Body)
		lastBody = nil
		json.Unmarshal(b, &lastBody)
		switch {
		case r.URL.Path == "/v2/stores":
			w.Write([]byte(`{"data":[{"id":12345,"type":"native","name":"Coeternal"}]}`))
		case r.URL.Path == "/v2/orders" && r.Method == "POST":
			if strings.Contains(string(b), `"zip":"00000"`) {
				w.WriteHeader(400)
				w.Write([]byte(`{"code":400,"error":{"reason":"BadRequest","message":"Recipient: 1 Main St, Lewes is not deliverable"}}`))
				return
			}
			w.Write([]byte(`{"data":{"id":987,"status":"draft","recipient":{"name":"Test Person","address1":"1 Main St"},"costs":{"total":"21.50"}}}`))
		case r.URL.Path == "/v2/orders/987" && r.Method == "GET":
			w.Write([]byte(`{"data":{"id":987,"status":"` + orderStatus + `"}}`))
		case r.URL.Path == "/v2/orders/987" && r.Method == "DELETE":
			w.WriteHeader(204)
		case r.URL.Path == "/v2/order-estimation-tasks" && r.Method == "POST":
			w.Write([]byte(`{"data":{"id":"t1","status":"pending"}}`))
		case r.URL.Path == "/v2/order-estimation-tasks":
			w.Write([]byte(`{"data":[{"id":"t1","status":"completed","costs":{"total":"21.50"}}]}`))
		default:
			w.WriteHeader(404)
			w.Write([]byte(`{"code":404,"error":{"reason":"NotFound","message":"no"}}`))
		}
	}))
	defer srv.Close()
	ts, _, err := New(envOf(map[string]string{"PRINTFUL_API_KEY": "k", "PRINTFUL_BASE_URL": srv.URL,
		"PRINTFUL_DESIGN_BASE_URL": "https://office.example/designs/", "TEST_SHIP_TO": ship}))
	if err != nil {
		t.Fatal(err)
	}
	p := ts.(*Printful)
	p.client.Sleep = func(time.Duration) {}
	args := map[string]any{"variant_id": 4011.0, "design": "test-print", "placement": "front", "technique": "dtg", "ship_to": "test"}

	if _, err := p.Run(tools.Call{Name: "printful_create_draft_order", Args: map[string]any{
		"variant_id": 4011.0, "design": "../x", "placement": "front", "technique": "dtg", "ship_to": "test"}}); err == nil {
		t.Fatal("a design outside the company's must be refused")
	}
	if _, err := p.Run(tools.Call{Name: "printful_create_draft_order", Args: map[string]any{
		"variant_id": 4011.0, "design": "test-print", "placement": "front", "technique": "dtg", "ship_to": "1 Main St"}}); err == nil {
		t.Fatal("the manager must not name an address")
	}
	res, err := p.Run(tools.Call{Name: "printful_create_draft_order", Args: args, IdempotencyKey: "abcdef0123456789abcdef0123456789abcdef"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(seen[0], "/v2/stores") || !strings.Contains(seen[1], "store=12345") {
		t.Fatal(seen)
	}
	it := lastBody["order_items"].([]any)[0].(map[string]any)
	layer := it["placements"].([]any)[0].(map[string]any)["layers"].([]any)[0].(map[string]any)
	if layer["url"] != "https://office.example/designs/test-print.png" || it["catalog_variant_id"] != 4011.0 ||
		lastBody["external_id"] != "coeternal-abcdef0123456789abcdef" {
		t.Fatal(lastBody)
	}
	pub, full := tools.Withhold(res.Output)
	pb, _ := json.Marshal(pub)
	fb, _ := json.Marshal(full)
	if strings.Contains(string(pb), "Main St") || !strings.Contains(string(fb), "Main St") || !strings.Contains(string(pb), "design_sha256") {
		t.Fatalf("public %s", pb)
	}

	res, err = p.Run(tools.Call{Name: "printful_estimate", Args: args})
	if err != nil || !strings.Contains(func() string { b, _ := json.Marshal(res.Output); return string(b) }(), "21.50") {
		t.Fatal(res, err)
	}

	// An address in an error is withheld.
	p.ship.Zip = "00000"
	_, err = p.Run(tools.Call{Name: "printful_create_draft_order", Args: args, IdempotencyKey: "x"})
	if err == nil || strings.Contains(err.Error(), "Main St") || strings.Contains(err.Error(), "Lewes") {
		t.Fatal(err)
	}

	// Only drafts can be deleted.
	if _, err := p.Run(tools.Call{Name: "printful_delete_draft_order", Args: map[string]any{"order_id": "987"}}); err != nil {
		t.Fatal(err)
	}
	orderStatus = "pending"
	if _, err := p.Run(tools.Call{Name: "printful_delete_draft_order", Args: map[string]any{"order_id": "987"}}); err == nil {
		t.Fatal("a charged order must not be deleted here")
	}
}

type recordedStores []entry.Entry

func (r recordedStores) All() []entry.Entry { return r }

func TestManagerStoreSelection(t *testing.T) {
	var header string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header = r.Header.Get("X-PF-Store-Id")
		if r.URL.Path == "/v2/stores" {
			io.WriteString(w, `{"data":[{"id":3,"name":"One"},{"id":4,"name":"Two"}]}`)
			return
		}
		io.WriteString(w, `{"data":[]}`)
	}))
	defer srv.Close()
	conf := map[string]string{"PRINTFUL_API_KEY": "test", "PRINTFUL_BASE_URL": srv.URL}
	create := func() *Printful {
		ts, _, err := New(envOf(conf))
		if err != nil {
			t.Fatal(err)
		}
		return ts.(*Printful)
	}
	p := create()
	p.UseLog(recordedStores{})
	choose := tools.Call{Name: "printful_select_store", Args: map[string]any{"store_id": float64(4)}}
	res, err := p.Run(choose)
	if err != nil {
		t.Fatal(err)
	}
	log := recordedStores{{"kind": "result", "role": "manager", "action": "manager tool: printful_select_store", "outcome": "success", "output": map[string]any{"result": res.Output}}}
	p = create()
	p.UseLog(log)
	if _, err = p.Run(tools.Call{Name: "printful_catalog"}); err != nil || header != "4" {
		t.Fatalf("restored store %q: %v", header, err)
	}
	conf["PRINTFUL_STORE_ID"] = "3"
	p = create()
	p.UseLog(log)
	if _, err = p.Run(choose); err == nil {
		t.Fatal("overrode operator pin")
	}
}
