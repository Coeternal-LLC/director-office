package office

// Card payments: shirts paid for in US dollars through Stripe's hosted Checkout, sold by Coeternal
// Word as seller of record. Sandbox only (go/internal/stripe refuses live keys and live objects).
//
// Each order is entries in the company log, so the log stays the record:
//   - intent "card order" (operation create), written before Stripe is called
//   - result that completes it: the Checkout Session opened (reference = session id), or why not
//   - result that follows it, once: "card order paid" when Stripe reports the session paid, or
//     "card order closed" when the session expired or its payment failed
//
// Webhooks only say which session to look at: the session is retrieved fresh from Stripe and
// checked against what the log recorded before anything is written. Buyer details (name, email,
// shipping address) go into the entry's private file, never the public log.

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/Coeternal-LLC/director-office/go/internal/approval"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	priv "github.com/Coeternal-LLC/director-office/go/internal/private"
	"github.com/Coeternal-LLC/director-office/go/internal/stripe"
)

const (
	CardOrderAction  = "card order"
	CardPaidAction   = "card order paid"
	CardClosedAction = "card order closed"
	CardOrderFormat  = "coeternal.cards.order/v1"
	cardSystem       = "Stripe sandbox"
	cardVia          = "api.stripe.com"
)

// CardStripe is the part of go/internal/stripe.Client the card shop uses.
type CardStripe interface {
	GetPrice(id string) (*stripe.Price, error)
	CreateCheckoutSession(p stripe.CheckoutParams, idemKey string) (*stripe.Session, error)
	GetCheckoutSession(id string) (*stripe.Session, error)
}

// Cards sells listed Stripe prices through hosted Checkout.
type Cards struct {
	Office        *Office
	Stripe        CardStripe
	Prices        map[string]bool // the only prices that can be bought
	SuccessURL    string          // the order id is added as ?order=
	CancelURL     string
	ShippingRates []string
	MaxOpen       int           // open checkouts at once
	TTL           time.Duration // how long a checkout stays open; Stripe allows 30m to 24h
	Now           func() time.Time
	// OnPaid, when set, is called once per paid order after its entry is written, with the
	// session as retrieved (shipping address included). Fulfillment hangs here.
	OnPaid func(orderID string, paidSeq int, s *stripe.Session)
	// Printer, when set, places one print order per paid order (cardprint.go). Only listed prices
	// whose Stripe metadata names the Printify product and variant can be bought then.
	Printer CardPrinter
	mu      sync.Mutex // one checkout or webhook at a time keeps check-then-write exact
	// MaxPrice, when set, replaces the price limit read from the log (tests). Otherwise the limit
	// is the latest card_max_price_cents the manager set (approval.ShopLimit); with none set, the
	// shop sells nothing.
	MaxPrice func() (int64, bool)
}

// CardOrder is an order as the log tells it.
type CardOrder struct {
	ID             string
	IntentSeq      int
	PriceID        string
	AmountSubtotal int64 // the price at order time, in cents
	SessionID      string
	ExpiresAt      int64
	Opened         bool   // a completion was written
	State          string // open, paid, closed, failed, unknown
	PaidSeq        int
	Payment        string
	PaidTotal      int64
	PaidOK         bool   // the paid entry's outcome is success (amounts matched)
	PrintProduct   string // Printify product and variant recorded at order time
	PrintVariant   int64
	PrintSeq       int    // the print order's intent
	PrintState     string // "", placed, failed, unknown
	PrintOrderID   string
}

func (c *Cards) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// CardOrders reads every card order from the log, by id.
func CardOrders(all []entry.Entry) map[string]*CardOrder {
	out := map[string]*CardOrder{}
	bySeq := map[int]*CardOrder{}   // by intent seq
	byPaid := map[int]*CardOrder{}  // by paid entry seq
	byPrint := map[int]*CardOrder{} // by print intent seq
	for _, e := range all {
		seq, _ := entry.Int(e["seq"])
		ref, _ := e["refers_to"].(map[string]any)
		rseq, hasRef := entry.Int(ref["seq"])
		switch {
		case e["kind"] == "intent" && e["action"] == CardOrderAction:
			in, _ := e["input"].(map[string]any)
			id := entry.Str(in["order_id"])
			amt, _ := entry.Int(in["unit_amount"])
			if id == "" || out[id] != nil {
				continue
			}
			o := &CardOrder{ID: id, IntentSeq: seq, PriceID: entry.Str(in["price_id"]), AmountSubtotal: int64(amt), State: "unknown"}
			if pr, ok := in["print"].(map[string]any); ok {
				v, _ := entry.Int(pr["variant_id"])
				o.PrintProduct, o.PrintVariant = entry.Str(pr["product_id"]), int64(v)
			}
			out[id], bySeq[seq] = o, o
		case e["kind"] == "result" && e["action"] == CardOrderAction && hasRef && ref["relation"] == "completes":
			o := bySeq[rseq]
			if o == nil || o.Opened {
				continue
			}
			o.Opened = true
			switch e["outcome"] {
			case "success":
				res, _ := e["output"].(map[string]any)
				o.SessionID = entry.Str(res["session_id"])
				exp, _ := entry.Int(res["expires_at"])
				o.ExpiresAt, o.State = int64(exp), "open"
			case "failure":
				o.State = "failed"
			default:
				o.State = "unknown"
			}
		case e["kind"] == "result" && hasRef && ref["relation"] == "follows" &&
			(e["action"] == CardPaidAction || e["action"] == CardClosedAction):
			o := bySeq[rseq]
			if o == nil || o.State == "paid" || o.State == "closed" {
				continue
			}
			if e["action"] == CardPaidAction {
				o.State, o.PaidSeq, o.PaidOK = "paid", seq, e["outcome"] == "success"
				payment, _ := e["output"].(map[string]any)
				o.Payment = entry.Str(payment["payment_intent"])
				total, _ := entry.Int(payment["amount_total"])
				o.PaidTotal = int64(total)
				if o.SessionID == "" {
					o.SessionID = entry.Str(payment["session_id"])
				}
				byPaid[seq] = o
			} else {
				o.State = "closed"
			}
		case e["kind"] == "intent" && e["action"] == CardPrintAction && hasRef && ref["relation"] == "follows":
			o := byPaid[rseq]
			if o == nil || o.PrintSeq != 0 {
				continue
			}
			o.PrintSeq, o.PrintState = seq, "unknown"
			byPrint[seq] = o
		case e["kind"] == "result" && e["action"] == CardPrintAction && hasRef && ref["relation"] == "completes":
			o := byPrint[rseq]
			if o == nil || o.PrintState != "unknown" {
				continue
			}
			switch e["outcome"] {
			case "success":
				o.PrintState, o.PrintOrderID = "placed", entry.Str(e["reference"])
			case "failure":
				o.PrintState = "failed"
			}
		}
	}
	return out
}

// CardError is a problem with the buyer's request rather than with the office.
type CardError struct{ Msg string }

func (e *CardError) Error() string { return e.Msg }

func newOrderID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "co_" + hex.EncodeToString(b), nil
}

func withOrder(base, id string) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("order", id)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// maxPrice is the most one item may cost, in cents.
func (c *Cards) maxPrice() (int64, bool) {
	if c.MaxPrice != nil {
		return c.MaxPrice()
	}
	v, _, ok := approval.ShopLimit(c.Office.Store.All(), approval.CardMaxPrice)
	return v, ok
}

// Checkout opens a Checkout Session for one listed price and returns the URL to send the buyer
// to, with the order id.
func (c *Cards) Checkout(priceID string) (checkoutURL, orderID string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.Prices[priceID] {
		return "", "", &CardError{"that item is not for sale"}
	}
	open := 0
	now := c.now().Unix()
	for _, o := range CardOrders(c.Office.Store.All()) {
		if o.State == "open" && o.ExpiresAt > now {
			open++
		}
	}
	if c.MaxOpen > 0 && open >= c.MaxOpen {
		return "", "", &CardError{"the shop is busy; try again in a little while"}
	}
	p, err := c.Stripe.GetPrice(priceID)
	if err != nil {
		return "", "", fmt.Errorf("reading the price: %w", err)
	}
	maxPrice, ok := c.maxPrice()
	if !ok {
		return "", "", &CardError{"the shop is not selling right now"} // no price limit set: refuse rather than guess
	}
	if p == nil || p.ID != priceID || p.Livemode || !p.Active || p.Currency != "usd" || p.Type != "one_time" || p.UnitAmount < 1 || p.UnitAmount > maxPrice {
		return "", "", &CardError{"that item is not for sale"}
	}
	var printTo map[string]any
	if c.Printer != nil {
		pp, pv, ok := printTarget(p.Metadata)
		if !ok {
			return "", "", &CardError{"that item is not for sale"} // no print mapping: it could not be fulfilled
		}
		printTo = map[string]any{"system": printSystem, "product_id": pp, "variant_id": pv}
	}
	id, err := newOrderID()
	if err != nil {
		return "", "", err
	}
	success, err1 := withOrder(c.SuccessURL, id)
	cancel, err2 := withOrder(c.CancelURL, id)
	if err1 != nil || err2 != nil {
		return "", "", errors.New("the return urls are malformed")
	}
	ttl := c.TTL
	if ttl < 30*time.Minute || ttl > 24*time.Hour {
		ttl = time.Hour
	}
	params := stripe.CheckoutParams{OrderID: id, PriceID: priceID, SuccessURL: success, CancelURL: cancel,
		ShippingRates: c.ShippingRates, ExpiresAt: c.now().Add(ttl)}
	input := map[string]any{"format": CardOrderFormat, "order_id": id, "price_id": priceID,
		"product_id": p.Product, "unit_amount": p.UnitAmount, "currency": p.Currency, "quantity": 1,
		"expires_at": params.ExpiresAt.Unix(), "seller_of_record": "Coeternal Word LLC"}
	if printTo != nil {
		input["print"] = printTo
	}
	intent, err := c.Office.append(map[string]any{"kind": "intent", "operation": "create", "action": CardOrderAction,
		"role": "service", "system": cardSystem, "via": cardVia, "outcome": "pending", "input": input})
	if err != nil {
		return "", "", err
	}
	iseq, _ := entry.Int(intent["seq"])
	idem := entry.Str(intent["entry_sha256"])
	s, serr := c.Stripe.CreateCheckoutSession(params, idem)
	var se *stripe.Error
	var ne net.Error
	if serr != nil && (errors.As(serr, &ne) || errors.As(serr, &se) && se.Retryable()) {
		s, serr = c.Stripe.CreateCheckoutSession(params, idem) // same key, same parameters
	}
	done := map[string]any{"kind": "result", "operation": "create", "action": CardOrderAction, "role": "service",
		"system": cardSystem, "via": cardVia, "refers_to": map[string]any{"seq": iseq, "relation": "completes"}}
	switch {
	case serr == nil && s != nil && !s.Livemode && strings.HasPrefix(s.ID, "cs_test_") && s.Status == "open" && s.PaymentStatus == "unpaid" && s.OrderID() == id && s.Currency == "usd" && s.AmountSubtotal == p.UnitAmount && s.ExpiresAt == params.ExpiresAt.Unix() && strings.HasPrefix(s.URL, "https://checkout.stripe.com/"):
		done["outcome"], done["reference"] = "success", s.ID
		done["output"] = map[string]any{"order_id": id, "session_id": s.ID, "expires_at": s.ExpiresAt,
			"amount_subtotal": s.AmountSubtotal, "currency": s.Currency}
	case serr == nil:
		done["outcome"] = "failure"
		done["output"] = map[string]any{"order_id": id, "problem": "Stripe returned a session that does not carry this order"}
	default:
		done["outcome"] = "failure"
		if errors.As(serr, &ne) || errors.As(serr, &se) && se.Retryable() {
			done["outcome"] = "unknown" // the session may exist; a retry with the same key would find it
		}
		done["output"] = map[string]any{"order_id": id, "error": "checkout unconfirmed"}
	}
	if _, err := c.Office.append(done); err != nil {
		return "", "", err
	}
	if done["outcome"] != "success" {
		return "", id, errors.New("checkout unconfirmed, check before retrying")
	}
	return s.URL, id, nil
}

// CardEvents are the webhook events the card shop acts on; others are acknowledged and ignored.
var CardEvents = map[string]bool{"checkout.session.completed": true, "checkout.session.async_payment_succeeded": true,
	"checkout.session.async_payment_failed": true, "checkout.session.expired": true}

// ErrNotReady asks Stripe to deliver the event again later: the order's own entries are not all
// written yet.
var ErrNotReady = errors.New("order not ready; retry")

// HandleEvent acts on a verified webhook event. It returns ErrNotReady (or another error) when
// Stripe should retry, and nil when the event is done with, including duplicates and events about
// sessions that are not the shop's.
func (c *Cards) HandleEvent(ev *stripe.Event) error {
	if !CardEvents[ev.Type] || ev.Data.Object.Object != "checkout.session" {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s, err := c.Stripe.GetCheckoutSession(ev.Data.Object.ID)
	if err != nil {
		return fmt.Errorf("retrieving the session: %w", err)
	}
	if s == nil || s.ID != ev.Data.Object.ID || s.Livemode || !strings.HasPrefix(s.ID, "cs_test_") {
		return errors.New("invalid Stripe checkout evidence")
	}
	id := s.OrderID()
	orders := CardOrders(c.Office.Store.All())
	o := orders[id]
	if id == "" || o == nil {
		return nil // not one of ours
	}
	if !o.Opened {
		return ErrNotReady
	}
	if o.State == "paid" || o.State == "closed" {
		return nil // already recorded; a duplicate or older event
	}
	if o.SessionID != "" && o.SessionID != s.ID {
		return nil // a session that carries our order id but is not the one we opened
	}
	// When the open was never confirmed (a timeout), a session carrying our order id can only be
	// the one we asked for: only the office's key puts order ids on sessions.
	follow := map[string]any{"kind": "result", "role": "service", "system": cardSystem, "via": cardVia,
		"reference": s.ID, "refers_to": map[string]any{"seq": o.IntentSeq, "relation": "follows"}}
	switch {
	case s.Status == "complete" && s.PaymentStatus == "paid":
		follow["operation"], follow["action"] = "pay", CardPaidAction
		out := map[string]any{"order_id": id, "session_id": s.ID, "payment_intent": s.PaymentIntent,
			"currency": s.Currency, "amount_subtotal": s.AmountSubtotal, "amount_tax": s.TotalDetails.AmountTax,
			"amount_shipping": s.TotalDetails.AmountShipping, "amount_total": s.AmountTotal}
		follow["outcome"] = "success"
		duplicate := false
		for _, old := range orders {
			if old.ID != id && (old.Payment == s.PaymentIntent || old.SessionID == s.ID) {
				duplicate = true
				break
			}
		}
		if duplicate || o.State == "failed" || !o.matchPaid(s) {
			// Money arrived, but not for what the log says was sold: record it, fulfill nothing.
			follow["outcome"] = "other"
			out["problem"] = "payment inconsistent with the original USD order or already claimed"
		}
		follow["amount"] = fmt.Sprintf("%d.%02d USD (sandbox)", s.AmountTotal/100, s.AmountTotal%100)
		var part *priv.Part
		if buyer := buyerOf(s); buyer != nil {
			marker, opening, err := priv.Commit(buyer)
			if err != nil {
				return err
			}
			out["buyer"], part = marker, &priv.Part{Openings: []map[string]any{opening}}
		}
		follow["output"] = out
		paid, err := c.Office.appendP(follow, part)
		if err != nil {
			return err
		}
		if follow["outcome"] == "success" {
			seq, _ := entry.Int(paid["seq"])
			if c.Printer != nil {
				if err := c.printOrder(id, s); err != nil {
					return nil // the payment is recorded; PrintPending picks the print order up again
				}
			}
			if c.OnPaid != nil {
				c.OnPaid(id, seq, s)
			}
		}
	case s.Status == "expired" || ev.Type == "checkout.session.async_payment_failed":
		reason := "checkout expired unpaid"
		if ev.Type == "checkout.session.async_payment_failed" {
			reason = "payment failed"
		}
		follow["operation"], follow["action"], follow["outcome"] = "cancel", CardClosedAction, "failure"
		follow["output"] = map[string]any{"order_id": id, "session_id": s.ID, "reason": reason}
		if _, err := c.Office.append(follow); err != nil {
			return err
		}
	}
	return nil // complete but not yet paid: a later async event settles it
}

func buyerOf(s *stripe.Session) map[string]any {
	b := map[string]any{}
	if d := s.CustomerDetails; d != nil {
		b["name"], b["email"], b["phone"] = d.Name, d.Email, d.Phone
		if d.Address != nil {
			b["billing_address"] = addressMap(d.Address)
		}
	}
	if ci := s.CollectedInformation; ci != nil && ci.ShippingDetails != nil {
		b["ship_to_name"] = ci.ShippingDetails.Name
		if ci.ShippingDetails.Address != nil {
			b["ship_to"] = addressMap(ci.ShippingDetails.Address)
		}
	}
	if len(b) == 0 {
		return nil
	}
	return b
}

func addressMap(a *stripe.Address) map[string]any {
	return map[string]any{"line1": a.Line1, "line2": a.Line2, "city": a.City, "state": a.State,
		"postal_code": a.PostalCode, "country": a.Country}
}

// CardOrderView is what anyone holding an order id may see: its state and amounts, nothing about
// the buyer.
func (c *Cards) CardOrderView(id string) (map[string]any, bool) {
	if !strings.HasPrefix(id, "co_") || len(id) != 35 {
		return nil, false
	}
	o := CardOrders(c.Office.Store.All())[id]
	if o == nil {
		return nil, false
	}
	state := o.State
	if state == "open" && o.ExpiresAt <= c.now().Unix() {
		state = "expired"
	}
	return map[string]any{"order_id": id, "state": state, "amount_subtotal": o.AmountSubtotal, "currency": "usd",
		"intent_seq": o.IntentSeq, "paid_seq": nilIfZero(o.PaidSeq), "print": printView(o)}, true
}

func printView(o *CardOrder) any {
	if o.PrintSeq == 0 {
		return nil
	}
	return map[string]any{"state": o.PrintState, "intent_seq": o.PrintSeq}
}

func nilIfZero(n int) any {
	if n == 0 {
		return nil
	}
	return n
}

// Describe is the card shop's line in /identity.
func (c *Cards) Describe() map[string]any {
	prices := make([]string, 0, len(c.Prices))
	for p := range c.Prices {
		prices = append(prices, p)
	}
	return map[string]any{"system": cardSystem, "seller_of_record": "Coeternal Word LLC", "prices": prices,
		"tax": "Stripe Tax", "ship_to": []string{"US"}, "max_open": c.MaxOpen}
}

// Require the same processor binding on initial payment and delayed print.
// Keep all components bounded before adding them.
func (o *CardOrder) matchPaid(s *stripe.Session) bool {
	if s == nil || s.Livemode || s.Status != "complete" || s.PaymentStatus != "paid" || s.OrderID() != o.ID || s.Currency != "usd" || s.AmountSubtotal != o.AmountSubtotal ||
		!strings.HasPrefix(s.PaymentIntent, "pi_") || len(s.PaymentIntent) <= 3 || s.AmountTotal < 1 || s.AmountTotal > 99999999 ||
		s.AmountSubtotal <= 0 || s.AmountSubtotal > s.AmountTotal || s.TotalDetails.AmountTax < 0 || s.TotalDetails.AmountTax > s.AmountTotal || s.TotalDetails.AmountShipping < 0 || s.TotalDetails.AmountShipping > s.AmountTotal {
		return false
	}
	return s.AmountSubtotal+s.TotalDetails.AmountTax+s.TotalDetails.AmountShipping == s.AmountTotal &&
		(o.SessionID == "" || o.SessionID == s.ID) && (o.State != "paid" || o.Payment == s.PaymentIntent && o.PaidTotal == s.AmountTotal)
}
