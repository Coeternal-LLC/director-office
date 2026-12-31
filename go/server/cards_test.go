package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/office"
	"github.com/Coeternal-LLC/director-office/go/internal/stripe"
)

// fakeKeyBody makes key-shaped strings that are plainly not keys.
var fakeKeyBody = strings.Repeat("x", 24)

func cardEnv(over map[string]string) func(string) string {
	m := map[string]string{"CARDS": "sandbox", "STRIPE_SECRET_KEY": "rk_test_" + fakeKeyBody,
		"STRIPE_WEBHOOK_SECRET": "whsec_test", "CARDS_PRICES": "price_a, price_b",
		"CARDS_SUCCESS_URL": "https://shop.example/thanks", "CARDS_CANCEL_URL": "https://shop.example/"}
	for k, v := range over {
		m[k] = v
	}
	return func(k string) string { return m[k] }
}

func TestNewCardsSettings(t *testing.T) {
	c, secret, off := newCards(&office.Office{}, cardEnv(nil))
	if c == nil || off != "" || secret != "whsec_test" || len(c.Prices) != 2 || c.MaxOpen != 20 || c.TTL != time.Hour {
		t.Fatalf("%v %q", c, off)
	}
	for name, over := range map[string]map[string]string{
		"off":          {"CARDS": ""},
		"live mode":    {"CARDS": "live"},
		"live key":     {"STRIPE_SECRET_KEY": "sk_live_" + fakeKeyBody},
		"no webhook":   {"STRIPE_WEBHOOK_SECRET": ""},
		"no prices":    {"CARDS_PRICES": " , "},
		"bad price":    {"CARDS_PRICES": "prod_x"},
		"http success": {"CARDS_SUCCESS_URL": "http://shop.example/"},
		"short ttl":    {"CARDS_TTL": "5m"},
		"bad max open": {"CARDS_MAX_OPEN": "0"},
	} {
		if c, _, off := newCards(&office.Office{}, cardEnv(over)); c != nil || off == "" {
			t.Errorf("%s: on", name)
		}
	}
}

func TestNewCardsPrinting(t *testing.T) {
	c, _, off := newCards(&office.Office{}, cardEnv(map[string]string{"CARDS_PRINT": "printify",
		"PRINTIFY_MANUAL_APPROVAL": "on", "PRINTIFY_API_TOKEN": "tok", "PRINTIFY_SHOP_ID": "1"}))
	if c == nil || c.Printer == nil || off != "" {
		t.Fatalf("%v %q", c, off)
	}
	if c, _, _ := newCards(&office.Office{}, cardEnv(nil)); c.Printer != nil {
		t.Fatal("printing on by default")
	}
}

func TestCardWebhookRefusesBadSignatures(t *testing.T) {
	s := &server{cards: &office.Cards{}, cardsSecret: "whsec_test"}
	mux := http.NewServeMux()
	s.cardRoutes(mux)
	body := `{"id":"evt_1","type":"checkout.session.completed","livemode":false,"data":{"object":{"id":"cs_test_1","object":"checkout.session"}}}`
	for _, sig := range []string{"", stripe.Sign([]byte(body), "whsec_other", time.Now())} {
		req := httptest.NewRequest("POST", "/cards/webhook", strings.NewReader(body))
		req.Header.Set("Stripe-Signature", sig)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("signature %q: %d", sig, w.Code)
		}
	}
	s.cards = nil
	s.cardsOff = "CARDS is not set to sandbox"
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("POST", "/cards/checkout", strings.NewReader("price_id=price_a")))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("off: %d", w.Code)
	}
}
