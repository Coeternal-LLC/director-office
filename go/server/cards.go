package server

// Card payments in US dollars through Stripe's hosted Checkout (go/internal/office/cards.go), with
// Coeternal Word as seller of record. Off unless CARDS=sandbox; sandbox only, refused in code
// otherwise, until selling for real is its own reviewed change.
//
// Settings:
//   CARDS=sandbox
//   STRIPE_SECRET_KEY        a restricted test key (rk_test_...), never logged
//   STRIPE_WEBHOOK_SECRET    the endpoint's signing secret (whsec_...)
//   CARDS_PRICES             comma-separated Stripe price ids that may be bought
//   CARDS_SUCCESS_URL        where Stripe sends the buyer after paying; ?order=<id> is added
//   CARDS_CANCEL_URL         where Stripe sends the buyer who backs out
//   CARDS_SHIPPING_RATES     optional comma-separated shipping_rate ids
//   CARDS_MAX_OPEN           default 20 open checkouts
//   CARDS_TTL                default 1h (30m to 24h)
//   CARDS_PRINT=printify     place an on-hold Printify order for each paid order; needs
//                            PRINTIFY_API_TOKEN (PRINTIFY_SHOP_ID optional) and
//                            PRINTIFY_MANUAL_APPROVAL=on, set only once a person has set the
//                            shop to manual order approval; listed prices then need
//                            printify_product_id and printify_variant_id in their Stripe metadata
//
//	POST /cards/checkout        form or JSON {price_id}; 303 to Stripe's hosted page
//	POST /cards/webhook         Stripe events, signature checked on the raw body
//	GET  /cards/orders/{id}     an order's state and amounts; nothing about the buyer
//	GET  /cards/return?order=   a plain page saying the order's state; a usable success or cancel URL

import (
	"errors"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"html/template"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/office"
	"github.com/Coeternal-LLC/director-office/go/internal/printorder"
	"github.com/Coeternal-LLC/director-office/go/internal/stripe"
	"github.com/Coeternal-LLC/director-office/go/internal/tools"
)

func splitList(v string) []string {
	var out []string
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func httpsURL(v string) bool {
	u, err := url.Parse(v)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Fragment == ""
}

// newCards builds the card shop and returns it with its webhook signing secret, or (nil, "", why)
// when it is off.
func newCards(o *office.Office, env tools.Env) (*office.Cards, string, string) {
	switch env("CARDS") {
	case "", "off":
		return nil, "", "CARDS is not set to sandbox"
	case "sandbox":
	default:
		return nil, "", "CARDS: want sandbox or off; live card payments are their own reviewed change"
	}
	client, err := stripe.New(env("STRIPE_SECRET_KEY"))
	if err != nil {
		return nil, "", "STRIPE_SECRET_KEY failed"
	}
	if !strings.HasPrefix(env("STRIPE_WEBHOOK_SECRET"), "whsec_") {
		return nil, "", "STRIPE_WEBHOOK_SECRET is not set"
	}
	prices := map[string]bool{}
	for _, p := range splitList(env("CARDS_PRICES")) {
		if !strings.HasPrefix(p, "price_") {
			return nil, "", "CARDS_PRICES: " + p + " is not a price id"
		}
		prices[p] = true
	}
	if len(prices) == 0 {
		return nil, "", "CARDS_PRICES lists no prices"
	}
	if !httpsURL(env("CARDS_SUCCESS_URL")) || !httpsURL(env("CARDS_CANCEL_URL")) {
		return nil, "", "CARDS_SUCCESS_URL and CARDS_CANCEL_URL must be https urls"
	}
	maxOpen, err1 := strconv.Atoi(cardsEnvOr(env, "CARDS_MAX_OPEN", "20"))
	ttl, err2 := time.ParseDuration(cardsEnvOr(env, "CARDS_TTL", "1h"))
	if err1 != nil || err2 != nil || maxOpen < 1 || ttl < 30*time.Minute || ttl > 24*time.Hour {
		return nil, "", "CARDS_MAX_OPEN or CARDS_TTL is malformed"
	}
	c := &office.Cards{Office: o, Stripe: client, Prices: prices, SuccessURL: env("CARDS_SUCCESS_URL"),
		CancelURL: env("CARDS_CANCEL_URL"), ShippingRates: splitList(env("CARDS_SHIPPING_RATES")),
		MaxOpen: maxOpen, TTL: ttl}
	switch env("CARDS_PRINT") {
	case "", "off":
	case "printify":
		if env("PRINTIFY_MANUAL_APPROVAL") != "on" {
			return nil, "", "CARDS_PRINT=printify needs PRINTIFY_MANUAL_APPROVAL=on: a person must first set the Printify shop to manual order approval"
		}
		p, err := printorder.New(env("PRINTIFY_API_TOKEN"), env("PRINTIFY_SHOP_ID"))
		if err != nil {
			return nil, "", "CARDS_PRINT failed"
		}
		c.Printer = p
	default:
		return nil, "", "CARDS_PRINT: want printify or off"
	}
	return c, env("STRIPE_WEBHOOK_SECRET"), ""
}

func cardsEnvOr(env tools.Env, k, def string) string {
	if v := env(k); v != "" {
		return v
	}
	return def
}

func (s *server) cardRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /cards/checkout", s.cardCheckout)
	mux.HandleFunc("POST /cards/webhook", s.cardWebhook)
	mux.HandleFunc("GET /cards/orders/{id}", s.cardOrder)
	mux.HandleFunc("GET /cards/return", s.cardReturn)
}

func (s *server) cardsReady(w http.ResponseWriter) bool {
	if s.cards == nil || s.startupErr != "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"detail": "card payments are off: " + s.cardsOff + s.startupErr})
		return false
	}
	return true
}

// cardCheckout takes a price id from a storefront form (or JSON) and redirects the buyer's
// browser to Stripe's hosted Checkout page.
func (s *server) cardCheckout(w http.ResponseWriter, r *http.Request) {
	if !s.cardsReady(w) {
		return
	}
	var price string
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		var body struct {
			PriceID string `json:"price_id"`
		}
		if raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<10)); err != nil || jcs.Exact(raw, &body) != nil {
			writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"detail": `body must be {"price_id": string}`})
			return
		}
		price = body.PriceID
	} else {
		r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
		price = r.FormValue("price_id")
	}
	to, id, err := s.cards.Checkout(price)
	var ce *office.CardError
	switch {
	case errors.As(err, &ce):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"detail": ce.Msg})
	case err != nil:
		log.Print("cards: checkout unconfirmed, reconcile before retry")
		writeJSON(w, http.StatusBadGateway, map[string]any{"detail": "payment unconfirmed, check the order before retrying", "order_id": id})
	default:
		http.Redirect(w, r, to, http.StatusSeeOther)
	}
}

// cardWebhook verifies a Stripe event on its raw body and hands it to the card shop. A non-2xx
// answer makes Stripe deliver it again.
func (s *server) cardWebhook(w http.ResponseWriter, r *http.Request) {
	if !s.cardsReady(w) {
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, 1<<20))
	if err != nil {
		http.Error(w, "read error", http.StatusBadRequest)
		return
	}
	ev, err := stripe.VerifyWebhook(raw, r.Header.Get("Stripe-Signature"), s.cardsSecret, time.Now())
	if err != nil {
		http.Error(w, "bad signature", http.StatusBadRequest)
		return
	}
	if err := s.cards.HandleEvent(ev); err != nil {
		log.Print("cards: authenticated event not processed, check journal and redelivery")
		http.Error(w, "not processed; retry", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *server) cardOrder(w http.ResponseWriter, r *http.Request) {
	if !s.cardsReady(w) {
		return
	}
	view, ok := s.cards.CardOrderView(r.PathValue("id"))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"detail": "no such order"})
		return
	}
	writeJSON(w, http.StatusOK, view)
}

var returnPage = template.Must(template.New("return").Parse(`<!doctype html><html lang="en"><meta charset="utf-8">` +
	`<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">` +
	`<meta name="viewport" content="width=device-width,initial-scale=1"><title>Your order</title>` +
	`<style>body{max-width:36rem;margin:12vh auto;padding:1.5rem;font:1.1rem/1.6 Georgia,serif}</style>` +
	`<main><h1>{{.Heading}}</h1><p>{{.Text}}</p>{{if .ID}}<p>Order {{.ID}}</p>{{end}}` +
	`<p>Sold by Coeternal Word LLC. This store is run by AI agents. Test mode: no real card was charged.</p></main></html>`))

// cardReturn is where Stripe sends the buyer back. It says what the log says: a payment shows as
// received only once the webhook has recorded it.
func (s *server) cardReturn(w http.ResponseWriter, r *http.Request) {
	if !s.cardsReady(w) {
		return
	}
	id := r.URL.Query().Get("order")
	view, ok := s.cards.CardOrderView(id)
	data := map[string]string{"Heading": "Order not found", "Text": "We have no order with that number."}
	if ok {
		data["ID"] = id
		switch view["state"] {
		case "paid":
			data["Heading"], data["Text"] = "Thank you", "Your payment is recorded. Your shirt will be printed and shipped to the address you gave."
		case "closed", "expired":
			data["Heading"], data["Text"] = "Checkout closed", "This checkout ended without a payment. Nothing was charged."
		default:
			data["Heading"], data["Text"] = "Waiting for the payment", "If you paid, it can take a moment to be recorded; reload this page shortly. If you went back, nothing was charged."
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	returnPage.Execute(w, data)
}
