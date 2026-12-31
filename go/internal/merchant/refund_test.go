package merchant

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/action"
	"github.com/Coeternal-LLC/director-office/go/internal/stripe"
)

var fixtureKey = "rk_test_" + strings.Repeat("t", 24)

func TestBoundRefund(t *testing.T) {
	var sent atomic.Int32
	var ref atomic.Value
	var disputed, done, wrong atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		send := func(v object) { _ = json.NewEncoder(w).Encode(v) }
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/account":
			send(object{"id": "acct_shop", "charges_enabled": true, "payouts_enabled": true})
		case "GET /v1/checkout/sessions/cs_test_123":
			send(object{"id": "cs_test_123", "client_reference_id": "test", "metadata": object{"order_id": "test"}, "livemode": false, "mode": "payment", "currency": "usd", "amount_total": 1000, "payment_status": "paid", "status": "complete", "payment_intent": "pi_123"})
		case "GET /v1/payment_intents/pi_123":
			send(object{"id": "pi_123", "metadata": object{"order_id": "test"}, "latest_charge": "ch_123", "amount": 1000, "amount_received": 1000, "currency": "usd", "status": "succeeded", "livemode": false})
		case "GET /v1/charges/ch_123":
			amount := 0
			if done.Load() {
				amount = 1000
			}
			send(object{"id": "ch_123", "status": "succeeded", "payment_intent": "pi_123", "disputed": disputed.Load(), "captured": true, "paid": true, "currency": "usd", "amount": 1000, "amount_captured": 1000, "amount_refunded": amount, "refunded": done.Load(), "livemode": false})
		case "GET /v1/refunds":
			if r.URL.Query().Get("payment_intent") != "pi_123" {
				t.Error("unscoped lookup")
			}
			list := []object{}
			if sent.Load() > 0 {
				k := ref.Load().(string)
				if wrong.Load() {
					k = "wrong"
				}
				status := "pending"
				if done.Load() {
					status = "succeeded"
				}
				list = append(list, object{"id": "re_one", "amount": 1000, "payment_intent": "pi_123", "currency": "usd", "status": status, "metadata": object{"office_ref": k}})
			}
			send(object{"data": list, "has_more": false})
		case "POST /v1/refunds":
			k := r.FormValue("metadata[office_ref]")
			if !digest.MatchString(k) || r.Header.Get("Idempotency-Key") != "refund-"+k || r.FormValue("amount") != "1000" || r.FormValue("payment_intent") != "pi_123" || len(r.Form) != 3 {
				t.Error("refund target or form")
			}
			ref.Store(k)
			sent.Add(1)
			w.Write([]byte("{"))
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(400)
		}
	}))
	defer server.Close()
	c, _ := stripe.New(fixtureKey)
	s := &service{processor: c.WithTestServer(server.URL), account: "acct_shop"}
	q := refundRequest{Action: "refund", Order: "test", Payment: "pi_123", Session: "cs_test_123", Amount: 1000, Seller: "spirit", Evidence: strings.Repeat("f", 64)}
	key := ""
	check := func(p action.Plan) bool {
		if p.Operation == "refund" {
			if key != "" && p.Key != key {
				t.Fatal("new idempotency key")
			}
			key = p.Key
			return p.Account == "acct_shop" && p.Unit == "usd_cent" && p.Amount == q.Amount
		}
		return p.Amount == 0 && digest.MatchString(p.Key) && p.Key != key
	}
	run := func(want string, count int32) {
		t.Helper()
		v, err := exercise(t, s, q, check, nil)
		if err != nil || sent.Load() != count {
			t.Fatalf("send count %d or error %v", sent.Load(), err)
		}
		if want == "unknown" {
			if v["state"] != "unknown" {
				t.Fatal("false refund confirmation")
			}
		} else if v["state"] != "recorded" || v["receipt"].(object)["status"] != want {
			t.Fatal("bad readback")
		}
	}
	disputed.Store(true)
	run("unknown", 0)
	disputed.Store(false)
	q.Amount = 999
	run("unknown", 0)
	q.Amount = 1000
	q.Order = "other"
	run("unknown", 0)
	q.Order = "test"
	run("unknown", 1)
	q.Evidence = strings.Repeat("a", 64)
	run("unknown", 1)
	q.Action, q.Nonce = "refund-status", "lookup"
	wrong.Store(true)
	run("unknown", 1)
	wrong.Store(false)
	run("pending", 1)
	done.Store(true)
	run("succeeded", 1)
}
func TestCredentialIsolation(t *testing.T) {
	for _, env := range []map[string]string{
		{"MERCHANT_STRIPE_KEY": "rk_live_unavailable", "MERCHANT_STRIPE_SELLER": "spirit", "MERCHANT_STRIPE_ACCOUNT": "acct_test"},
		{"MERCHANT_STRIPE_KEY": fixtureKey, "MERCHANT_STRIPE_SELLER": "word", "MERCHANT_STRIPE_ACCOUNT": "acct_test"},
		{"MERCHANT_STRIPE_KEY": fixtureKey, "MERCHANT_STRIPE_SELLER": "spirit", "MERCHANT_STRIPE_ACCOUNT": "acct_test", "STRIPE_SECRET_KEY": fixtureKey},
		{"PRINTIFY_API_TOKEN": "old", "MERCHANT_PRINTIFY_TOKEN": "other", "MERCHANT_PRINTIFY_SHOP": "123"},
	} {
		if _, err := New(func(k string) string { return env[k] }, nil); err == nil {
			t.Fatal("unsafe profile")
		}
	}
}
