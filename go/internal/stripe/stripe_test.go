package stripe

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fakeKeyBody makes key-shaped strings that are plainly not keys.
var fakeKeyBody = strings.Repeat("x", 24)

var testKey = "rk_test_" + fakeKeyBody

func TestNewRefusesLiveKeys(t *testing.T) {
	for _, k := range []string{"sk_live_" + fakeKeyBody, "rk_live_" + fakeKeyBody, "pk_test_" + fakeKeyBody, "", "sk_test_short", "sk_test_" + fakeKeyBody + " x"} {
		if _, err := New(k); err == nil {
			t.Errorf("New(%q) accepted", k)
		}
	}
	if _, err := New(testKey); err != nil {
		t.Fatal(err)
	}
}

func TestWithTestServerRefusesRemoteHosts(t *testing.T) {
	c, _ := New(testKey)
	defer func() {
		if recover() == nil {
			t.Fatal("a remote base was accepted")
		}
	}()
	c.WithTestServer("https://evil.example")
}

func TestCheckoutForm(t *testing.T) {
	f := CheckoutParams{OrderID: "co_1", PriceID: "price_1", SuccessURL: "https://s/?order=co_1", CancelURL: "https://c/",
		ShippingRates: []string{"shr_a", "shr_b"}, ExpiresAt: time.Unix(1800000000, 0)}.Form()
	want := map[string]string{"mode": "payment", "line_items[0][price]": "price_1", "line_items[0][quantity]": "1",
		"client_reference_id": "co_1", "metadata[order_id]": "co_1", "payment_intent_data[metadata][order_id]": "co_1",
		"automatic_tax[enabled]": "true", "shipping_address_collection[allowed_countries][0]": "US",
		"shipping_options[1][shipping_rate]": "shr_b", "expires_at": "1800000000"}
	for k, v := range want {
		if f.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, f.Get(k), v)
		}
	}
}

func TestCreateCheckoutSession(t *testing.T) {
	var got *http.Request
	var form string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		r.ParseForm()
		form = r.PostForm.Encode()
		json.NewEncoder(w).Encode(map[string]any{"id": "cs_test_1", "url": "https://checkout.stripe.com/c/pay/cs_test_1",
			"client_reference_id": "co_1", "metadata": map[string]any{"order_id": "co_1"}, "livemode": false})
	}))
	defer srv.Close()
	c, _ := New(testKey)
	c = c.WithTestServer(srv.URL)
	s, err := c.CreateCheckoutSession(CheckoutParams{OrderID: "co_1", PriceID: "price_1", SuccessURL: "https://s", CancelURL: "https://c"}, "idem-1")
	if err != nil {
		t.Fatal(err)
	}
	if s.OrderID() != "co_1" || s.URL == "" {
		t.Fatalf("session %+v", s)
	}
	if got.URL.Path != "/v1/checkout/sessions" || got.Header.Get("Idempotency-Key") != "idem-1" ||
		got.Header.Get("Authorization") != "Bearer "+testKey || got.Header.Get("Stripe-Version") != APIVersion {
		t.Fatalf("request %s %v", got.URL.Path, got.Header)
	}
	if !strings.Contains(form, "automatic_tax%5Benabled%5D=true") {
		t.Fatalf("form %s", form)
	}
	if _, err := c.CreateCheckoutSession(CheckoutParams{OrderID: "co_1", PriceID: "price_1", SuccessURL: "https://s", CancelURL: "https://c"}, ""); err == nil {
		t.Fatal("no idempotency key accepted")
	}
}

func TestLiveObjectsAndErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/checkout/sessions/cs_live_1":
			json.NewEncoder(w).Encode(map[string]any{"id": "cs_live_1", "livemode": true})
		case "/v1/prices/price_gone":
			w.WriteHeader(404)
			w.Write([]byte(`{"error":{"type":"invalid_request_error","code":"resource_missing","message":"No such price"}}`))
		default:
			w.WriteHeader(500)
		}
	}))
	defer srv.Close()
	c, _ := New(testKey)
	c = c.WithTestServer(srv.URL)
	if _, err := c.GetCheckoutSession("cs_live_1"); err == nil {
		t.Fatal("live session accepted")
	}
	_, err := c.GetPrice("price_gone")
	se, ok := err.(*Error)
	if !ok || se.Status != 404 || se.Code != "resource_missing" || se.Retryable() {
		t.Fatalf("error %v", err)
	}
	_, err = c.GetPrice("price_x")
	if se, ok := err.(*Error); !ok || !se.Retryable() {
		t.Fatalf("500 not retryable: %v", err)
	}
	if _, err := c.GetPrice("price_../x"); err == nil {
		t.Fatal("path in id accepted")
	}
}

func TestVerifyWebhook(t *testing.T) {
	secret := "whsec_test"
	now := time.Unix(1800000000, 0)
	body := []byte(`{"id":"evt_1","type":"checkout.session.completed","livemode":false,"data":{"object":{"id":"cs_test_1","object":"checkout.session"}}}`)
	ev, err := VerifyWebhook(body, Sign(body, secret, now), secret, now)
	if err != nil || ev.Data.Object.ID != "cs_test_1" {
		t.Fatalf("%v %+v", err, ev)
	}
	// rotated secret: Stripe sends several v1 signatures; any one matching is enough
	h := Sign(body, "whsec_old", now) + ",v1=" + strings.Split(Sign(body, secret, now), "v1=")[1]
	if _, err := VerifyWebhook(body, h, secret, now); err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		body   []byte
		header string
		secret string
	}{
		"tampered":   {[]byte(strings.Replace(string(body), "cs_test_1", "cs_test_2", 1)), Sign(body, secret, now), secret},
		"wrong key":  {body, Sign(body, "whsec_other", now), secret},
		"stale":      {body, Sign(body, secret, now.Add(-10*time.Minute)), secret},
		"no secret":  {body, Sign(body, "", now), ""},
		"no header":  {body, "", secret},
		"v0 only":    {body, strings.Replace(Sign(body, secret, now), "v1=", "v0=", 1), secret},
		"live event": {[]byte(`{"id":"evt_2","livemode":true}`), Sign([]byte(`{"id":"evt_2","livemode":true}`), secret, now), secret},
	}
	for name, c := range cases {
		if _, err := VerifyWebhook(c.body, c.header, c.secret, now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
