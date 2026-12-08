package merch

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Coeternal-LLC/director-office/internal/stablemerch"
	"github.com/Coeternal-LLC/director-office/internal/tools"
)

func envOf(m map[string]string) tools.Env { return func(k string) string { return m[k] } }

func key(domain, alg string) ([]byte, error) {
	s := sha256.Sum256([]byte(domain + alg))
	return s[:], nil
}

func TestSettings(t *testing.T) {
	if ts, why, err := New(envOf(nil)); ts != nil || why == "" || err != nil {
		t.Fatal("must be off by default")
	}
	if _, _, err := New(envOf(map[string]string{"MERCH_STABLEMERCH": "on", "MERCH_TEST_SHIP_TO": "{}"})); err == nil {
		t.Fatal("an incomplete test address must be refused")
	}
	ts, _, err := New(envOf(map[string]string{"MERCH_STABLEMERCH": "on"}))
	if err != nil || ts == nil {
		t.Fatal(err)
	}
	for _, s := range ts.Specs() {
		if strings.Contains(s.Name, "commit") || strings.Contains(s.Name, "pay") {
			t.Fatalf("a paid step is offered: %s", s.Name)
		}
	}
	m := ts.(*Merch)
	if err := m.UseKeys(key); err != nil {
		t.Fatal(err)
	}
	if a := m.Accounts(); len(a) != 1 || a[0]["key_domain"] != IdentityDomain {
		t.Fatal(a)
	}
	if d := Designs(); len(d) == 0 || d[0] != "test-print" {
		t.Fatal(d)
	}
}

// A fake StableMerch that skips sign-in (stablemerch's own tests cover it) and records requests.
func TestRun(t *testing.T) {
	var got map[string]any
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(stablemerch.HeaderSIWX) == "" {
			host := strings.TrimPrefix("https://"+r.Host, "https://")
			ch, _ := json.Marshal(map[string]any{"extensions": map[string]any{"sign-in-with-x": map[string]any{
				"info": map[string]any{"domain": host, "uri": "https://" + host + r.URL.Path, "version": "1",
					"nonce": "abcdefgh12", "issuedAt": "2026-12-08T09:00:00.000Z"},
				"supportedChains": []any{map[string]any{"chainId": "eip155:8453", "type": "eip191"}}}}})
			w.Header().Set("PAYMENT-REQUIRED", base64.StdEncoding.EncodeToString(ch))
			w.WriteHeader(402)
			return
		}
		b, _ := io.ReadAll(r.Body)
		got = nil
		json.Unmarshal(b, &got)
		switch {
		case r.URL.Path == "/api/drafts" && r.Method == "POST":
			w.Write([]byte(`{"draft":{"id":"d1","status":"created","image_url":"` + got["image_url"].(string) + `"}}`))
		case strings.HasSuffix(r.URL.Path, "/prepare-order"):
			if strings.Contains(string(b), "Nowhere") {
				w.WriteHeader(400)
				w.Write([]byte(`{"code":"ADDRESS_CORRECTION_REQUIRED","suggested":{"street_address":"1 Main Street"}}`))
				return
			}
			w.Write([]byte(`{"draft":{"id":"d1","status":"order_ready","order":{"destinations":[{"street_address":"1 Main St"}],"total":"18.00"}}}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	ship := `{"full_name":"Test Person","street_address":"1 Main St","address_locality":"Town","address_region":"DE","postal_code":"19958","address_country":"US"}`
	ts, _, _ := New(envOf(map[string]string{"MERCH_STABLEMERCH": "on", "STABLEMERCH_BASE_URL": srv.URL, "MERCH_TEST_SHIP_TO": ship}))
	m := ts.(*Merch)
	if err := m.UseKeys(key); err != nil {
		t.Fatal(err)
	}
	m.client.HTTP = srv.Client()

	if _, err := m.Run(tools.Call{Name: "merch_create_draft", Args: map[string]any{"product_slug": "shirt", "design": "../secret"}}); err == nil {
		t.Fatal("a design outside the company's must be refused")
	}
	res, err := m.Run(tools.Call{Name: "merch_create_draft", IdempotencyKey: "abc123",
		Args: map[string]any{"product_slug": "shirt", "design": "test-print", "size": "L"}})
	if err != nil {
		t.Fatal(err)
	}
	if got["client_request_id"] != "coeternal-abc123" || !strings.HasPrefix(got["image_url"].(string), "data:image/png;base64,") || got["quantity"] != 1.0 {
		t.Fatal(got)
	}
	pub, _ := tools.Withhold(res.Output)
	if b, _ := json.Marshal(pub); strings.Contains(string(b), "base64,") {
		t.Fatal("the design's inline data reached the output")
	}

	if _, err := m.Run(tools.Call{Name: "merch_prepare_order", Args: map[string]any{"draft_id": "d1", "ship_to": "1 Main St"}}); err == nil {
		t.Fatal("the manager must not be able to name an address")
	}
	res, err = m.Run(tools.Call{Name: "merch_prepare_order", Args: map[string]any{"draft_id": "d1", "ship_to": "test"}})
	if err != nil {
		t.Fatal(err)
	}
	d := got["fulfillment"].(map[string]any)["methods"].([]any)[0].(map[string]any)["destinations"].([]any)[0].(map[string]any)
	if d["full_name"] != "Test Person" {
		t.Fatal(got)
	}
	pub, full := tools.Withhold(res.Output)
	pb, _ := json.Marshal(pub)
	fb, _ := json.Marshal(full)
	if strings.Contains(string(pb), "Main St") || !strings.Contains(string(fb), "Main St") || !strings.Contains(string(pb), "18.00") {
		t.Fatalf("public %s\nfull %s", pb, fb)
	}

	// An address error must not carry the address into the log.
	bad := strings.Replace(ship, "Town", "Nowhere", 1)
	ts2, _, _ := New(envOf(map[string]string{"MERCH_STABLEMERCH": "on", "STABLEMERCH_BASE_URL": srv.URL, "MERCH_TEST_SHIP_TO": bad}))
	m2 := ts2.(*Merch)
	m2.UseKeys(key)
	m2.client.HTTP = srv.Client()
	_, err = m2.Run(tools.Call{Name: "merch_prepare_order", Args: map[string]any{"draft_id": "d1", "ship_to": "test"}})
	if err == nil || strings.Contains(err.Error(), "Main") || !strings.Contains(err.Error(), "ADDRESS_CORRECTION_REQUIRED") {
		t.Fatal(err)
	}
}
