package storefront

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/office"
	"github.com/Coeternal-LLC/director-office/go/internal/shop"
	journal "github.com/Coeternal-LLC/director-office/go/internal/store"
)

const inscription = `{"inscription":"private text"}`

var statusRequest = `{"token":"` + token + `"}`

// This one-buyer fixture stands in for the signed order journal. It never
// creates a real invoice. A synthetic response is supplied by each test.
type intake struct {
	offer                                         Offer
	bound                                         OrderRequest
	saved                                         *Order
	invoice                                       map[string]any
	accepts, requests, reads                      int
	closed, sold, withdrawn, loseReply, readError bool
}

func newIntake() *intake {
	o := item()
	o.Kind, o.Currency, o.ProductID, o.MaxSupply = Certificate, TestUSDC, "demo", 2
	product := map[string]any{"id": o.ProductID, "title": o.Title, "price_cents": o.PriceCents, "product_seq": 1, "authorization_seq": 0}
	pay := map[string]any{"chain_id": chain, "token": testToken, "to": eth.ChecksumAddress([20]byte{19: 1}),
		"amount_base_units": "12500000", "amount": "12.50 USDC"}
	invoice := map[string]any{"payment_rule": shop.PaymentRule(), "order_id": "ff00112233445566", "order_seq": 2,
		"product": product, "pay": pay, "expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		"status": "awaiting payment", "status_token": "hidden token", "inscription": "private text", "note": "private note"}
	return &intake{offer: o, invoice: invoice}
}

func (f *intake) Catalog(context.Context) (Catalog, error) {
	return Catalog{Open: !f.closed, Listings: []Listing{{f.offer, !f.sold}}}, nil
}

func (f *intake) Lookup(_ context.Context, key string, retry *OrderRequest) (*Order, error) {
	if f.saved != nil && (key != f.bound.Token || retry != nil && !reflect.DeepEqual(*retry, f.bound)) {
		return nil, refused
	}
	return f.saved, nil
}

func (f *intake) Accept(_ context.Context, q OrderRequest) (Order, bool, error) {
	f.accepts++
	o := f.offer
	if f.closed || f.sold || f.saved != nil || q.OfferSHA256 != o.OfferSHA256 || q.SKU != o.SKU {
		return Order{}, false, refused
	}
	f.bound = q
	f.saved = &Order{Signature: "fixture-signature", Receipt: Receipt{
		Schema: "coeternal.storefront.receipt/v1", Scope: strings.Repeat("e", 64), Seller: "Spirit", OrderID: strings.Repeat("4", 32),
		Kind: o.Kind, ProductID: o.ProductID, VariantID: o.VariantID, OfferSHA256: o.OfferSHA256, Quantity: 1,
		PriceCents: o.PriceCents, Currency: o.Currency, Title: o.Title, Terms: o.Terms, AcceptedAt: time.Now().Add(-2 * time.Hour).Unix(),
		CustomerCommitment: strings.Repeat("c", 64),
	}}
	return *f.saved, true, nil
}

func (f *intake) RequestTestInvoice(_ context.Context, id string, check func(map[string]any) (Invoice, error)) (Invoice, error) {
	if f.saved == nil || id != f.saved.Receipt.OrderID || f.withdrawn {
		return Invoice{}, refused
	}
	f.requests++
	if f.loseReply {
		return Invoice{}, refused
	}
	i, err := check(f.invoice)
	if err == nil {
		f.saved.Invoice = &i
	}
	return i, err
}

func (f *intake) Products() []any {
	o := f.offer
	p := shop.Product{ID: o.ProductID, Title: o.Title, Description: o.Description, PriceCents: int64(o.PriceCents), MaxSupply: 2}
	m := p.Map()
	m["product_seq"], m["available"], m["listed"], m["chain_id"], m["token"] = 1, 1, true, chain, testToken
	return []any{m}
}

func (f *intake) Order(id, key string) (map[string]any, error) {
	f.reads++
	if id != f.invoice["order_id"] || key != "" || f.readError {
		return nil, refused
	}
	return f.invoice, nil
}

func workflow(t *testing.T, f *intake, s TestShop) Core {
	t.Helper()
	c, err := NewCheckout(store, f, s)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func post(t *testing.T, c Core, path, body string) Result {
	t.Helper()
	w := run(t, c, "POST", store.CheckoutOrigin+path, body)
	var out Result
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Signature != "fixture-signature" {
		t.Fatalf("%s: status %d, missing signed projection", path, w.Code)
	}
	for _, private := range []string{"hidden token", "private text", "private note", "buyer@example.test", "Example Road", token} {
		if strings.Contains(w.Body.String(), private) {
			t.Fatal("private data returned")
		}
	}
	return out
}

func TestInProcessShopViews(t *testing.T) {
	// Exercise the real local Office projection on a synthetic journal.
	// No network, Shop.Place, vault, signing key or payment is involved.
	f := newIntake()
	log, err := journal.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	row := func(e entry.Entry) {
		t.Helper()
		e["seq"] = log.Len()
		v, err := jcs.Plain(e)
		if err != nil {
			t.Fatal(err)
		}
		if err := log.Append(v.(entry.Entry)); err != nil {
			t.Fatal(err)
		}
	}
	row(entry.Entry{"kind": "attestation"})
	row(entry.Entry{"kind": "result", "action": shop.ProductAction, "outcome": "success",
		"output": map[string]any{"result": map[string]any{"product": f.Products()[0]}}})
	// Store the public shape only. The synthetic upstream response also
	// includes private fields that the checkout must not expose.
	intent := map[string]any{}
	for _, key := range []string{"order_id", "product", "pay", "expires_at"} {
		intent[key] = f.invoice[key]
	}
	row(entry.Entry{"kind": "intent", "role": "service", "action": shop.OrderAction, "input": intent})
	asset, err := eth.ParseAddress(testToken)
	if err != nil {
		t.Fatal(err)
	}
	s := &office.Shop{Office: &office.Office{Store: log}, ChainID: chain, Token: asset, TokenName: "USDC"}
	c := workflow(t, f, s)
	if w := run(t, c, "GET", store.CheckoutOrigin+buy, ""); w.Code != 200 {
		t.Fatal("missing offer")
	}
	body := order(inscription)
	got := post(t, c, "/orders", body)
	if got.Status != "awaiting payment" || got.Invoice == nil || got.Invoice.Pay.Amount != "12.50 USDC" {
		t.Fatalf("invoice unavailable: %q", got.Status)
	}
	f.closed = true
	if again := post(t, c, "/orders", body); !reflect.DeepEqual(got, again) {
		t.Fatal("invoice changed after closure")
	}
	row(entry.Entry{"kind": "result", "role": "service", "action": shop.OrderAction, "outcome": "success", "refers_to": map[string]any{"seq": 2}})
	if v := post(t, c, "/status", statusRequest); v.Status != "issued" || v.Invoice != nil || v.Receipt.OrderID != got.Receipt.OrderID || f.requests != 1 || f.accepts != 1 {
		t.Fatal("issued receipt available after closure, no further payment expected")
	}
}

func TestPrintIntakeAfterClosure(t *testing.T) {
	f := newIntake()
	variant := int64(7)
	f.offer.Kind, f.offer.VariantID, f.offer.Currency = Print, &variant, USD
	c := workflow(t, f, nil)
	body := order(customer)
	original := post(t, c, "/orders", body)
	if original.Status != "received" || original.Invoice != nil || *original.Receipt.VariantID != variant {
		t.Fatal("signed USD intake")
	}
	f.closed = true
	if v := post(t, c, "/orders", body); !reflect.DeepEqual(v, original) {
		t.Fatal("duplicate intake")
	}
	for _, change := range []string{strings.Replace(body, "Alex", "Other", 1), strings.Replace(body, revision, token, 1)} {
		if w := run(t, c, "POST", store.CheckoutOrigin+"/orders", change); w.Code != 404 {
			t.Fatal("reused capability for changed order")
		}
	}
	f.saved.Fulfilled = true
	if v := post(t, c, "/status", statusRequest); v.Status != "shipped" || v.Invoice != nil || f.accepts != 1 || f.requests != 0 {
		t.Fatal("shipping evidence, no USD charge")
	}
}

func TestCheckoutNeverRepostsAfterAmbiguity(t *testing.T) {
	for _, reason := range []string{"lost", "revoked", "new approval", "new product", "wrong amount", "wrong asset", "new field", "status", "rule", "deadline"} {
		t.Run(reason, func(t *testing.T) {
			f := newIntake()
			p := f.invoice["product"].(map[string]any)
			pay := f.invoice["pay"].(map[string]any)
			switch reason {
			case "lost":
				f.loseReply = true
			case "revoked":
				f.withdrawn = true
			case "new approval":
				p["authorization_seq"] = 9
			case "new product":
				p["product_seq"] = 9
			case "wrong amount":
				pay["amount_base_units"] = "12500001"
			case "wrong asset":
				pay["token"] = pay["to"]
			case "new field":
				pay["redirect"] = "https://other.test"
			case "status":
				f.invoice["status"] = "issued"
			case "rule":
				f.invoice["payment_rule"] = "different"
			case "deadline":
				f.invoice["expires_at"] = "2000-01-01T12:00:00Z"
			}
			c := workflow(t, f, f)
			for range 2 {
				v := post(t, c, "/orders", order(inscription))
				if v.Status != "checkout requires reconciliation" || v.Invoice != nil {
					t.Fatal("unsafe checkout after uncertain reply")
				}
				f.closed = true
			}
			want := 1
			if f.withdrawn {
				want = 0
			}
			if f.accepts != 1 || f.requests != want || f.reads != 0 {
				t.Fatal("unexpected dispatch or retry")
			}
		})
	}
}

func TestPaymentLinkSuppressed(t *testing.T) {
	for _, event := range []string{"expired", "unknown", "changed payee", "changed sequence", "unavailable", "deadline"} {
		t.Run(event, func(t *testing.T) {
			f := newIntake()
			c := workflow(t, f, f)
			want := "checkout status unavailable"
			if event == "deadline" {
				f.invoice["expires_at"] = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
				want = "payment deadline passed"
			}
			if v := post(t, c, "/orders", order(inscription)); event == "deadline" && v.Invoice != nil {
				t.Fatal("initial reply arrived after deadline")
			}
			switch event {
			case "expired":
				f.invoice["status"] = "expired"
				want = "expired"
			case "unknown":
				f.invoice["status"] = "paid"
			case "changed payee":
				f.invoice["pay"].(map[string]any)["to"] = eth.ChecksumAddress([20]byte{19: 2})
			case "changed sequence":
				f.invoice["order_seq"] = 3
			case "unavailable":
				f.readError = true
			}
			if v := post(t, c, "/status", statusRequest); v.Status != want || v.Invoice != nil || f.requests != 1 || f.reads != 1 {
				t.Fatalf("got %q, want %q without payment details", v.Status, want)
			}
		})
	}
}

func TestBadIntakeOrPreflight(t *testing.T) {
	f := newIntake()
	c := workflow(t, f, f)
	for _, v := range []string{customer, `{"inscription":"  "}`, `{"inscription":"a\t"}`} {
		if w := run(t, c, "POST", store.CheckoutOrigin+"/orders", order(v)); w.Code != 404 {
			t.Fatal("invalid inscription")
		}
	}
	for key, value := range map[string]any{"chain_id": 1, "token": "other", "price_cents": 1251, "max_supply": 1, "available": 0, "listed": false, "id": "other", "title": "changed", "authorization_seq": -1, "notice": "changed"} {
		products := f.Products()
		products[0].(map[string]any)[key] = value
		if _, err := preflight(products, f.offer); err == nil {
			t.Fatalf("changed %s", key)
		}
	}
	if _, err := preflight(append(f.Products(), f.Products()...), f.offer); err == nil {
		t.Fatal("duplicate match")
	}
	f.sold = true
	if w := run(t, c, "POST", store.CheckoutOrigin+"/orders", order(inscription)); w.Code != 404 {
		t.Fatal("sold out")
	}
	f.sold = false
	variant := int64(5)
	f.offer.Kind, f.offer.Currency, f.offer.VariantID = Print, USD, &variant
	for old, replacement := range map[string]string{"US": "CA", "CA": "XX", "90210": "900-1", "Alex": " ", "buyer@example.test": "buyer@.test"} {
		if w := run(t, c, "POST", store.CheckoutOrigin+"/orders", order(strings.Replace(customer, old, replacement, 1))); w.Code != 404 {
			t.Fatal("invalid address or email")
		}
	}
	if f.accepts != 0 || f.requests != 0 {
		t.Fatal("invalid intake reached core acceptance")
	}
}

func TestWrongOfferOrReceipt(t *testing.T) {
	f := newIntake()
	c := workflow(t, f, f)
	variant := int64(5)
	f.offer.VariantID = &variant
	if _, err := c.Offer(t.Context(), f.offer.SKU, revision); err == nil {
		t.Fatal("certificate with print variant")
	}
	f.offer.VariantID = nil
	for _, v := range []*int64{nil, new(int64), &variant} {
		f.offer.Kind = Print
		f.offer.VariantID = v
		if _, err := c.Offer(t.Context(), f.offer.SKU, revision); err == nil {
			t.Fatal("bad print variant or currency")
		}
	}
	f.offer.Kind, f.offer.VariantID = Certificate, nil
	if _, err := workflow(t, f, nil).Offer(t.Context(), f.offer.SKU, revision); err == nil {
		t.Fatal("missing shop accepted")
	}
	post(t, c, "/orders", order(inscription))
	receipt := f.saved.Receipt
	for _, change := range []func(*Receipt){
		func(r *Receipt) { r.Seller = "Creator" },
		func(r *Receipt) { r.Scope = "other" },
		func(r *Receipt) { r.VariantID = &variant },
		func(r *Receipt) { r.Quantity = 2 },
		func(r *Receipt) { r.OfferSHA256 = "" },
		func(r *Receipt) { r.OrderID = "missing" },
	} {
		f.saved.Receipt = receipt
		change(&f.saved.Receipt)
		if w := run(t, c, "POST", store.CheckoutOrigin+"/status", statusRequest); w.Code != 404 || f.reads != 0 {
			t.Fatal("invalid receipt reached buyer or shop")
		}
	}
}
