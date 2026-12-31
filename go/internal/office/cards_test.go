package office

import (
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/stripe"
)

type fakeStripe struct {
	price      stripe.Price
	sessions   map[string]*stripe.Session
	byIdem     map[string]*stripe.Session
	creates    int
	failCreate []error // returned by the next creates, in order
	onCreate   func()  // runs inside a create, like a webhook arriving mid-call
}

func newFakeStripe() *fakeStripe {
	return &fakeStripe{price: stripe.Price{ID: "price_shirt", Active: true, Currency: "usd", UnitAmount: 3000,
		Type: "one_time", Product: "prod_shirt"}, sessions: map[string]*stripe.Session{}, byIdem: map[string]*stripe.Session{}}
}

func (f *fakeStripe) GetPrice(id string) (*stripe.Price, error) {
	if id != f.price.ID {
		return nil, &stripe.Error{Status: 404, Code: "resource_missing"}
	}
	p := f.price
	return &p, nil
}

func (f *fakeStripe) CreateCheckoutSession(p stripe.CheckoutParams, idem string) (*stripe.Session, error) {
	f.creates++
	if s := f.byIdem[idem]; s != nil { // Stripe's idempotency: same key, same session
		if len(f.failCreate) > 0 {
			err := f.failCreate[0]
			f.failCreate = f.failCreate[1:]
			return nil, err
		}
		return s, nil
	}
	s := &stripe.Session{ID: "cs_test_" + p.OrderID, URL: "https://checkout.stripe.com/c/pay/x", Status: "open",
		PaymentStatus: "unpaid", ClientReferenceID: p.OrderID, Metadata: map[string]string{"order_id": p.OrderID},
		Currency: "usd", AmountSubtotal: f.price.UnitAmount, ExpiresAt: p.ExpiresAt.Unix()}
	f.sessions[s.ID], f.byIdem[idem] = s, s
	if f.onCreate != nil {
		f.onCreate()
	}
	if len(f.failCreate) > 0 {
		err := f.failCreate[0]
		f.failCreate = f.failCreate[1:]
		return nil, err
	}
	return s, nil
}

func (f *fakeStripe) GetCheckoutSession(id string) (*stripe.Session, error) {
	s := f.sessions[id]
	if s == nil {
		return nil, &stripe.Error{Status: 404, Code: "resource_missing"}
	}
	cp := *s
	return &cp, nil
}

// pay marks a session paid, as Stripe would after the buyer pays.
func (f *fakeStripe) pay(id string) {
	s := f.sessions[id]
	s.Status, s.PaymentStatus, s.PaymentIntent = "complete", "paid", "pi_test_1"
	s.TotalDetails.AmountTax, s.TotalDetails.AmountShipping = 180, 500
	s.AmountTotal = s.AmountSubtotal + 180 + 500
	s.CustomerDetails = &struct {
		Email   string          `json:"email"`
		Name    string          `json:"name"`
		Phone   string          `json:"phone"`
		Address *stripe.Address `json:"address"`
	}{Email: "buyer@example.com", Name: "Ada Buyer"}
}

func event(typ, sessionID string) *stripe.Event {
	ev := &stripe.Event{ID: "evt_" + sessionID, Type: typ}
	ev.Data.Object.ID, ev.Data.Object.Object = sessionID, "checkout.session"
	return ev
}

func newCards(t *testing.T) (*Cards, *fakeStripe) {
	o, _ := newOffice(t, signer(t))
	reader, _ := age.GenerateHybridIdentity()
	o.Private = &PrivateFiles{Dir: t.TempDir(), Recipients: []age.Recipient{reader.Recipient()}}
	fs := newFakeStripe()
	return &Cards{Office: o, Stripe: fs, Prices: map[string]bool{"price_shirt": true}, SuccessURL: "https://shop.example/thanks",
		CancelURL: "https://shop.example/", MaxOpen: 2, TTL: time.Hour,
		MaxPrice: func() (int64, bool) { return 20000, true }}, fs
}

func TestCardCheckoutAndPayment(t *testing.T) {
	c, fs := newCards(t)
	url, id, err := c.Checkout("price_shirt")
	if err != nil || url == "" || !strings.HasPrefix(id, "co_") {
		t.Fatalf("%q %q %v", url, id, err)
	}
	all := c.Office.Store.All()
	if len(all) != 2 || all[0]["kind"] != "intent" || all[1]["outcome"] != "success" {
		t.Fatalf("entries %v", all)
	}
	sid := "cs_test_" + id
	if view, _ := c.CardOrderView(id); view["state"] != "open" {
		t.Fatalf("view %v", view)
	}
	// completed but not yet paid (delayed payment method): nothing is written
	fs.sessions[sid].Status = "complete"
	if err := c.HandleEvent(event("checkout.session.completed", sid)); err != nil || c.Office.Store.Len() != 2 {
		t.Fatalf("%v %d", err, c.Office.Store.Len())
	}
	paid := 0
	c.OnPaid = func(oid string, seq int, s *stripe.Session) { paid++ }
	fs.pay(sid)
	for i := 0; i < 3; i++ { // duplicates and both event types: one paid entry
		for _, typ := range []string{"checkout.session.completed", "checkout.session.async_payment_succeeded"} {
			if err := c.HandleEvent(event(typ, sid)); err != nil {
				t.Fatal(err)
			}
		}
	}
	all = c.Office.Store.All()
	if len(all) != 3 || paid != 1 {
		t.Fatalf("%d entries, paid %d times", len(all), paid)
	}
	e := all[2]
	if e["action"] != CardPaidAction || e["outcome"] != "success" || e["amount"] != "36.80 USD (sandbox)" {
		t.Fatalf("paid entry %v", e)
	}
	out := e["output"].(map[string]any)
	buyer, _ := out["buyer"].(map[string]any)
	if buyer["withheld"] != "private" {
		t.Fatalf("buyer not withheld: %v", out)
	}
	if line := string(c.Office.Store.Lines(2, 1)[0]); strings.Contains(line, "buyer@example.com") || strings.Contains(line, "Ada Buyer") {
		t.Fatal("buyer details in the public log")
	}
	if p := entry.CheckFields(e); len(p) > 0 {
		t.Fatal(p)
	}
	if _, err := os.Stat(c.Office.Private.Path(2)); err != nil {
		t.Fatalf("no private file for the paid entry: %v", err)
	}
	// a late expiry event changes nothing
	fs.sessions[sid].Status = "expired"
	if err := c.HandleEvent(event("checkout.session.expired", sid)); err != nil || c.Office.Store.Len() != 3 {
		t.Fatal("late event wrote")
	}
	if view, _ := c.CardOrderView(id); view["state"] != "paid" {
		t.Fatalf("view %v", view)
	}
}

func TestCardRefusals(t *testing.T) {
	c, fs := newCards(t)
	var ce *CardError
	if _, _, err := c.Checkout("price_other"); !errors.As(err, &ce) {
		t.Fatalf("unlisted price: %v", err)
	}
	fs.price.UnitAmount = 20001
	if _, _, err := c.Checkout("price_shirt"); !errors.As(err, &ce) {
		t.Fatalf("price over the cap: %v", err)
	}
	fs.price.UnitAmount, fs.price.Currency = 3000, "eur"
	if _, _, err := c.Checkout("price_shirt"); !errors.As(err, &ce) {
		t.Fatalf("non-USD price: %v", err)
	}
	fs.price.Currency = "usd"
	c.Checkout("price_shirt")
	c.Checkout("price_shirt")
	if _, _, err := c.Checkout("price_shirt"); !errors.As(err, &ce) {
		t.Fatalf("over MaxOpen: %v", err)
	}
	if c.Office.Store.Len() != 4 {
		t.Fatalf("refusals wrote entries: %d", c.Office.Store.Len())
	}
	// events about sessions that are not ours are acknowledged and ignored
	fs.sessions["cs_test_foreign"] = &stripe.Session{ID: "cs_test_foreign", Status: "complete", PaymentStatus: "paid"}
	if err := c.HandleEvent(event("checkout.session.completed", "cs_test_foreign")); err != nil || c.Office.Store.Len() != 4 {
		t.Fatal("foreign session")
	}
	if err := c.HandleEvent(event("payment_intent.succeeded", "pi_1")); err != nil {
		t.Fatal(err)
	}
}

func TestCardTimeoutThenPaid(t *testing.T) {
	c, fs := newCards(t)
	timeout := &net.OpError{Op: "read", Err: errors.New("i/o timeout")}
	fs.failCreate = []error{timeout, timeout} // the retry times out too
	if _, _, err := c.Checkout("price_shirt"); err == nil {
		t.Fatal("no error")
	}
	if fs.creates != 2 {
		t.Fatalf("%d creates", fs.creates)
	}
	all := c.Office.Store.All()
	if all[1]["outcome"] != "unknown" {
		t.Fatalf("completion %v", all[1])
	}
	// the session did exist; the buyer paid on it: the payment is still recorded once
	if problems := entry.VerifyChain(all, false); len(problems) > 0 {
		t.Fatalf("timed out checkout cannot be replayed: %v", problems)
	}
	id := entry.Str(all[0]["input"].(map[string]any)["order_id"])
	sid := "cs_test_" + id
	fs.pay(sid)
	if err := c.HandleEvent(event("checkout.session.completed", sid)); err != nil {
		t.Fatal(err)
	}
	if c.Office.Store.Len() != 3 || c.Office.Store.All()[2]["action"] != CardPaidAction {
		t.Fatal("payment after a timeout was not recorded")
	}
}

func TestCardAmountMismatchAndExpiry(t *testing.T) {
	c, fs := newCards(t)
	_, id1, _ := c.Checkout("price_shirt")
	_, id2, _ := c.Checkout("price_shirt")
	fs.pay("cs_test_" + id1)
	fs.sessions["cs_test_"+id1].AmountSubtotal = 1 // not what the log says was sold
	called := false
	c.OnPaid = func(string, int, *stripe.Session) { called = true }
	if err := c.HandleEvent(event("checkout.session.completed", "cs_test_"+id1)); err != nil {
		t.Fatal(err)
	}
	last := c.Office.Store.Last()
	if last["outcome"] != "other" || called {
		t.Fatalf("mismatch recorded as %v, fulfilled %v", last["outcome"], called)
	}
	fs.sessions["cs_test_"+id2].Status = "expired"
	if err := c.HandleEvent(event("checkout.session.expired", "cs_test_"+id2)); err != nil {
		t.Fatal(err)
	}
	if l := c.Office.Store.Last(); l["action"] != CardClosedAction {
		t.Fatalf("expiry %v", l)
	}
	if v, _ := c.CardOrderView(id2); v["state"] != "closed" {
		t.Fatalf("view %v", v)
	}
	if _, ok := c.CardOrderView("co_guess"); ok {
		t.Fatal("bad id answered")
	}
}

func TestCardTimeoutThenRetrySucceeds(t *testing.T) {
	c, fs := newCards(t)
	fs.failCreate = []error{&stripe.Error{Status: 500}}
	url, _, err := c.Checkout("price_shirt")
	if err != nil || url == "" || fs.creates != 2 || len(fs.sessions) != 1 {
		t.Fatalf("%v creates=%d sessions=%d", err, fs.creates, len(fs.sessions))
	}
}

// The price limit is the latest card_max_price_cents the manager set; with none, nothing sells.
func TestCardPriceLimitFromLog(t *testing.T) {
	c, fs := newCards(t)
	c.MaxPrice = nil
	var ce *CardError
	if _, _, err := c.Checkout("price_shirt"); !errors.As(err, &ce) || c.Office.Store.Len() != 0 {
		t.Fatalf("no limit set: %v", err)
	}
	permit(t, c.Office, map[string]any{"set_shop_limit": map[string]any{"card_max_price_cents": 4000}})
	setLimit := func(cents int64) {
		in, err := c.Office.append(map[string]any{"kind": "intent", "operation": "configure", "action": "manager tool: set_shop_limit",
			"role": "manager", "system": "office", "outcome": "pending", "input": map[string]any{"tool": "set_shop_limit"}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Office.append(map[string]any{"kind": "result", "operation": "configure", "action": "manager tool: set_shop_limit",
			"role": "manager", "system": "office", "outcome": "success", "refers_to": map[string]any{"seq": in["seq"], "relation": "completes"},
			"output": map[string]any{"result": map[string]any{"name": "card_max_price_cents", "cents": cents}}}); err != nil {
			t.Fatal(err)
		}
	}
	setLimit(2999) // the fake price is $30.00
	if _, _, err := c.Checkout("price_shirt"); !errors.As(err, &ce) {
		t.Fatalf("price above the limit: %v", err)
	}
	setLimit(3000)
	if _, _, err := c.Checkout("price_shirt"); err != nil {
		t.Fatalf("at the limit: %v", err)
	}
	for _, params := range []map[string]any{{"set_shop_limit": map[string]any{"card_max_price_cents": 2000}}, {}} {
		permit(t, c.Office, params)
		if _, _, err := c.Checkout("price_shirt"); !errors.As(err, &ce) {
			t.Fatalf("stale shop limit: %v", err)
		}
	}
	_ = fs
}
