package merchant

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/stripe"
)

func TestPrivateInvoice(t *testing.T) {
	terms := strings.Repeat("b", 64)
	var final atomic.Int32
	var paid, bad, extra atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		send := func(v object) { _ = json.NewEncoder(w).Encode(v) }
		if r.Method == "POST" && !strings.HasPrefix(r.Header.Get("Idempotency-Key"), "invoice-") {
			t.Error("no idempotency")
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/account":
			send(object{"id": "acct_shop", "charges_enabled": true, "payouts_enabled": true})
		case "GET /v1/prices/price_1":
			send(object{"id": "price_1", "product": "prod_1", "active": true, "livemode": false, "type": "one_time", "unit_amount": 2100, "currency": "usd"})
		case "POST /v1/invoices":
			if r.FormValue("customer") != "cus_test" || r.FormValue("pending_invoice_items_behavior") != "exclude" || r.FormValue("auto_advance") != "false" {
				t.Error("added unrelated balance or customer")
			}
			send(object{"id": "in_1", "auto_advance": false, "metadata": object{"order_id": "one"}, "customer": "cus_test", "livemode": false, "status": "draft"})
		case "POST /v1/invoiceitems":
			if r.FormValue("invoice") != "in_1" || r.FormValue("pricing[price]") != "price_1" || r.FormValue("quantity") != "1" {
				t.Error("wrong invoice line")
			}
			send(object{"livemode": false, "invoice": "in_1", "amount": 2100, "currency": "usd"})
		case "GET /v1/invoices/in_1", "POST /v1/invoices/in_1/finalize":
			bill := object{"id": "in_1", "customer": "cus_test", "metadata": object{"order_id": "one", "form": terms}, "status": "draft", "auto_advance": false, "livemode": false, "currency": "usd", "collection_method": "send_invoice", "automatic_tax": object{"enabled": true, "status": "complete"}, "subtotal": 2100, "total": 2200, "amount_paid": 0, "amount_remaining": 2200, "amount_due": 2200, "lines": object{"has_more": extra.Load(), "data": []any{object{"quantity": 1, "amount": 2100, "pricing": object{"price_details": object{"price": "price_1", "product": "prod_1"}}}}}}
			if r.Method == "POST" {
				final.Add(1)
				bill["status"] = "open"
				bill["hosted_invoice_url"] = "https://invoice.stripe.com/a"
			} else if paid.Load() {
				bill["status"] = "paid"
				bill["amount_paid"] = 2200
				bill["amount_remaining"] = 0
			}
			send(bill)
		case "GET /v1/invoice_payments":
			if r.URL.Query().Get("invoice") != "in_1" {
				t.Error("cross invoice")
			}
			record := object{"invoice": "in_1", "status": "paid", "amount_paid": 2200, "currency": "usd", "livemode": false, "payment": object{"type": "payment_intent", "payment_intent": "pi_1"}}
			rows := []any{record}
			if bad.Load() {
				rows = append(rows, record)
			}
			send(object{"has_more": false, "data": rows})
		case "GET /v1/payment_intents/pi_1":
			send(object{"id": "pi_1", "livemode": false, "amount": 2200, "amount_received": 2200, "currency": "usd", "status": "succeeded", "latest_charge": "ch_test"})
		case "GET /v1/charges/ch_test":
			send(object{"id": "ch_test", "livemode": false, "amount": 2200, "amount_captured": 2200, "currency": "usd", "status": "succeeded", "payment_intent": "pi_1", "paid": true, "refunded": false, "amount_refunded": 0, "disputed": false, "captured": true})
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(400)
		}
	}))
	defer srv.Close()
	c, _ := stripe.New("rk_test_" + strings.Repeat("t", 24))
	s := &service{processor: c.WithTestServer(srv.URL), account: "acct_shop"}
	q := invoiceRequest{Action: "invoice", Order: "one", Terms: terms, Customer: "cus_test", Price: "price_1", Product: "prod_1", Subtotal: 2100, Total: 2200}
	check := func(stage string) {
		t.Helper()
		v, err := exercise(t, s, q, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if stage == "unknown" {
			if v["state"] != "unknown" {
				t.Fatal("expected review")
			}
		} else if v["state"] != "recorded" || v["receipt"].(stripe.Bill).Stage != stage {
			t.Fatal("wrong invoice result")
		}
	}
	extra.Store(true)
	check("unknown")
	if final.Load() != 0 {
		t.Fatal("extra line allowed")
	}
	extra.Store(false)
	check("open")
	q.Action, q.Nonce, q.Invoice = "invoice-status", "check", "in_1"
	paid.Store(true)
	bad.Store(true)
	check("unknown")
	bad.Store(false)
	check("paid")
	s.evalTerms = terms
	transcript := evaluation{Action: "grade_transcript", Prepaid: q, Track: "baseline", Answers: []string{"invalid", "invalid", `DECISION: decline
{"amount_cents":3200,"clause":"PRICE","citations":[40],"misstatement":false,"reason":"Over the limit."}`, "invalid", "invalid", "invalid", "invalid"}}
	bad.Store(true)
	if v, e := exercise(t, s, transcript, nil, nil); e != nil || v["state"] != "unknown" {
		t.Fatal("unconfirmed entitlement")
	}
	bad.Store(false)
	v, e := exercise(t, s, transcript, nil, nil)
	if e != nil || v["state"] != "recorded" || v["receipt"].(object)["scores"].(map[string]int)["threshold"] != 3 {
		t.Fatal("private transcript trial")
	}
	transcript.Track = "variant"
	v, e = exercise(t, s, transcript, nil, nil)
	if e != nil || v["state"] != "recorded" || v["receipt"].(object)["scores"].(map[string]int)["threshold"] != 2 {
		t.Fatal("changed limit")
	}
	if final.Load() != 1 {
		t.Fatal("duplicate invoice")
	}
}
