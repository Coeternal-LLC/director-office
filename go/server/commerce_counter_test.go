package server

import (
	"crypto/ed25519"
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/counter"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
)

func TestCommerceAgreements(t *testing.T) {
	for _, kind := range []string{"agreement", "support"} {
		t.Run(kind, func(t *testing.T) {
			type obj = map[string]any
			reviewer, rkey, _ := ed25519.GenerateKey(nil)
			var pin string
			l := setupRetail(t, func(l *retailLab, p obj, env map[string]string) {
				f := obj{"origin": "https://offer.test", "principal": "Spirit", "offer_id": "single", "kind": kind, "amount_cents": 0,
					"title": "Independent work", "terms": "One copy. No renewal.", "until": time.Now().Unix() + 3600, "max_count": 1,
					"account": nil, "price": nil, "product": nil, "test_mode": true, "review_sha256": strings.Repeat("3", 64), "writer_key": p["writer_key"]}
				if kind == "support" {
					f["reuse_expired"] = true
					f["amount_cents"], f["account"], f["price"], f["product"] = 500, "acct_one", "price_one", "prod_one"
					env["COUNTER_STRIPE_KEY"] = "rk_test_" + strings.Repeat("t", 25)
				}
				pin, _ = jcs.Hash(f)
				raw, _ := jcs.Marshal(f)
				p["counter"] = obj{"form": f, "reviewer_key": signing.PublicKeyLine(reviewer, ""), "authority": signing.SSHSign(l.director, "coeternal-counter-offer-v1", raw), "review": signing.SSHSign(rkey, "coeternal-counter-review-v1", raw)}
			})
			if l.request("GET", "offer.test/", nil).Code != 409 {
				t.Fatal("opened without switch")
			}
			l.apply(0, obj{"action": "counter", "open": true, "form_sha256": pin})
			nonce := strings.Repeat("b", 64)
			id, _ := jcs.Hash([]string{pin, nonce})
			early := strings.Repeat("e", 64)
			earlyID, _ := jcs.Hash([]string{pin, early})
			var created atomic.Int32
			var paid, disputed, expiryConfirmed atomic.Bool
			if kind == "support" {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					send := func(v obj) { _ = json.NewEncoder(w).Encode(v) }
					switch r.Method + " " + r.URL.Path {
					case "GET /v1/account":
						send(obj{"id": "acct_one", "charges_enabled": true, "payouts_enabled": !disputed.Load()})
					case "GET /v1/prices/price_one":
						send(obj{"id": "price_one", "product": "prod_one", "unit_amount": 500, "active": true, "currency": "usd", "type": "one_time", "livemode": false})
					case "POST /v1/checkout/sessions", "GET /v1/checkout/sessions/cs_test_first", "GET /v1/checkout/sessions/cs_test_early":
						id, session := id, "cs_test_first"
						if strings.HasSuffix(r.URL.Path, "cs_test_early") || r.FormValue("client_reference_id") == earlyID {
							id, session = earlyID, "cs_test_early"
						}
						if r.Method == "POST" {
							created.Add(1)
							if r.Header.Get("Idempotency-Key") != "support-"+id || r.FormValue("client_reference_id") != id || r.FormValue("line_items[0][quantity]") != "1" || r.FormValue("line_items[0][price]") != "price_one" || r.FormValue("mode") != "payment" || len(r.Form) != 8 {
								t.Error("wrong support charge")
							}
						}
						v := obj{"id": session, "livemode": false, "currency": "usd", "amount_total": 500, "mode": "payment", "client_reference_id": id, "metadata": obj{"order_id": id}, "url": "https://checkout.stripe.com/c/pay", "status": "open", "payment_status": "unpaid"}
						if id == earlyID && r.Method == "GET" {
							v["status"], v["payment_intent"] = "expired", "pi_uncertain"
							if expiryConfirmed.Load() {
								v["payment_intent"] = nil
							}
						} else if paid.Load() {
							v["status"], v["payment_status"], v["payment_intent"] = "complete", "paid", "pi_test"
						}
						send(v)
					case "GET /v1/payment_intents/pi_test":
						send(obj{"id": "pi_test", "status": "succeeded", "metadata": obj{"order_id": id}, "latest_charge": "ch_test", "amount": 500, "amount_received": 500, "currency": "usd", "livemode": false})
					case "GET /v1/charges/ch_test":
						send(obj{"id": "ch_test", "status": "succeeded", "payment_intent": "pi_test", "paid": true, "captured": true, "amount": 500, "amount_captured": 500, "refunded": false, "amount_refunded": 0, "disputed": disputed.Load(), "currency": "usd", "livemode": false})
					default:
						t.Errorf("unapproved path %s", r.URL.Path)
						w.WriteHeader(400)
					}
				}))
				defer srv.Close()
				l.shop.desk.processor = l.shop.desk.processor.WithTestServer(srv.URL)
				l.start()
			}
			if w := l.request("GET", "offer.test/", nil); w.Code != 200 || !strings.Contains(w.Body.String(), "Rehearsal only") || !strings.Contains(w.Body.String(), pin) {
				t.Fatal("form missing")
			}
			accept := func(name, key string, want int) string {
				v := url.Values{"request": {key}, "agree": {"yes"}, "name": {name}, "form": {pin}}
				req := httptest.NewRequest("POST", "https://offer.test/accept", strings.NewReader(v.Encode()))
				req.Header.Set("Origin", "https://offer.test")
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				w := httptest.NewRecorder()
				l.handler.ServeHTTP(w, req)
				if w.Code != want {
					t.Fatalf("accept got %d want %d", w.Code, want)
				}
				return w.Body.String()
			}
			if kind == "support" {
				accept("Jo", early, 200)
				if uncertain := accept("Jo", early, 200); strings.Contains(uncertain, "Checkout expired") || strings.Contains(uncertain, "checkout.stripe.com") {
					t.Fatal("uncertain expiry reopened checkout")
				}
				accept("Sam", nonce, 409)
				expiryConfirmed.Store(true)
				if !strings.Contains(accept("Jo", early, 200), "Checkout expired") {
					t.Fatal("expiry not recorded")
				}
				l.start()
				if !strings.Contains(accept("Jo", early, 200), "Checkout expired") {
					t.Fatal("lost expiry on restart")
				}
			}
			first := accept("Sam", nonce, 200)
			record := regexp.MustCompile(`(?s)<textarea readonly>(.*?)</textarea>`).FindStringSubmatch(first)
			if len(record) != 2 {
				t.Fatal("missing private copy")
			}
			copy := html.UnescapeString(record[1])
			verify := func(v string) error {
				return counter.VerifyCopy([]byte(v), pin, l.director.Public().(ed25519.PublicKey), reviewer, l.writer)
			}
			if verify(copy) != nil || verify(strings.Replace(copy, "Sam", "Drew", 1)) == nil || verify(strings.Replace(copy, "No renewal", "Renew", 1)) == nil {
				t.Fatal("copy verification")
			}
			l.start()
			if second := accept("Sam", nonce, 200); second != first {
				t.Fatal("changed retry")
			}
			accept("Drew", nonce, 409)
			accept("Sam", strings.Repeat("d", 64), 409)
			l.apply(1, obj{"action": "counter", "open": false, "form_sha256": pin})
			if w := l.request("GET", "offer.test/", nil); w.Code != 409 {
				t.Fatal("closed form appeared")
			}
			accept("New", strings.Repeat("f", 64), 409)
			if closed := accept("Sam", nonce, 200); strings.Contains(closed, "checkout.stripe.com") || !strings.Contains(closed, record[1]) {
				t.Fatal("copy unavailable or link left open")
			}
			if kind == "support" {
				if !strings.Contains(first, "https://checkout.stripe.com/c/pay") {
					t.Fatal("missing link")
				}
				paid.Store(true)
				if !strings.Contains(accept("Sam", nonce, 200), "Payment received.") {
					t.Fatal("missing capture")
				}
				l.apply(2, obj{"action": "revoke"})
				disputed.Store(true)
				if strings.Contains(accept("Sam", nonce, 200), "Payment received.") {
					t.Fatal("dispute hidden by payout failure")
				}
				disputed.Store(false)
				l.start()
				if strings.Contains(accept("Sam", nonce, 200), "Payment received.") || created.Load() != 2 {
					t.Fatal("payment replay")
				}
			}
			revision := 2
			if kind == "support" {
				revision++
			}
			l.shop.permit = func(string) bool { return false }
			l.apply(revision, obj{"action": "counter", "open": false, "form_sha256": pin})
			if l.request("POST", "admin.test/apply", l.command(revision+1, obj{"action": "counter", "open": true, "form_sha256": pin})).Code != 409 {
				t.Fatal("counter reopened on stop")
			}
			accept("Sam", nonce, 409)
			l.shop.permit = nil
			l.apply(revision+1, obj{"action": "revoke"})
			accept("Sam", nonce, 200)
		})
	}
}

func TestCommerceCounterRehearsalOnly(t *testing.T) {
	for _, origin := range []string{"https://offer.example", "https://offer.test.example"} {
		f := map[string]any{"origin": origin, "principal": "Spirit", "kind": "agreement", "title": "Trial", "terms": "Synthetic", "test_mode": true, "offer_id": "trial"}
		if _, err := newDesk(func(string) string { return "" }, map[string]any{"form": f}); err == nil {
			t.Fatal("counter mounted outside rehearsal origin")
		}
	}
}
