package office

// The wallet store: printed products the Director approved, paid for in test USDC from the buyer's
// wallet, through the certificate shop's orders, addresses and payment watcher (shop.go).
//
//   - Order: the office asks Printify what the item and its delivery cost and refuses if that, with
//     room for tax, is above the shop limit wallet_max_cost_cents. Only then does it take the order.
//     The name and address go to the private record (shop.Vault), never the log.
//   - Payment: as for certificates; the office can also submit it for the buyer (walletpay.go).
//   - Printing (Fulfill): each paid order gets one Printify order, created on hold and never sent to
//     production here, as for card sales (cardprint.go).
//
// Nothing stops a paid order on cost. What cannot be printed, or looks wrong once it is ordered, is
// logged as needing a refund or a person, and stays listed (NeedsAttention) until the manager
// records how it was settled.

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/mail"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Coeternal-LLC/director-office/go/internal/approval"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/printorder"
	priv "github.com/Coeternal-LLC/director-office/go/internal/private"
	"github.com/Coeternal-LLC/director-office/go/internal/shop"
)

// StorePrinter quotes, places and reads back print orders; go/internal/printorder.Client is one.
type StorePrinter interface {
	CardPrinter
	Quote(a printorder.Address, productID string, variantID int64) (printorder.Cost, error)
	Order(id string) (status string, cost printorder.Cost, err error)
}

// Wallet is the part of the shop that sells printed products.
type Wallet struct {
	Printer         StorePrinter
	TaxPercent      int64 // set aside for tax: Printify's quotes leave it out
	QuotesPerMinute int   // over all buyers: behind the gateway their addresses cannot be told apart
	// Checkout submits buyers' payments and pays their gas (walletpay.go).
	Checkout          *eth.Account
	PaymentsPerMinute int // signed payments looked up on the chain, over all buyers

	mu       sync.Mutex // one new payment at a time: they share Checkout's transaction numbers
	settleMu sync.Mutex // one pass of SettlePending at a time
	printMu  sync.Mutex // one pass of Fulfill at a time
	quotes   perMinute
	payments perMinute
	statusMu sync.Mutex // guards status
	status   map[string]any
}

// Recipient is who a printed order ships to, as the buyer gives it.
type Recipient struct {
	Name     string `json:"name"`
	Email    string `json:"email"`
	Address1 string `json:"address1"`
	Address2 string `json:"address2"`
	City     string `json:"city"`
	State    string `json:"state"`
	Zip      string `json:"zip"`
}

var (
	statePattern = regexp.MustCompile(`^[A-Z]{2}$`)
	zipPattern   = regexp.MustCompile(`^[0-9]{5}(-[0-9]{4})?$`)
)

// tidy trims the fields and reports what is wrong with them, or "". It never repeats them.
func (r *Recipient) tidy() string {
	r.State = strings.ToUpper(r.State)
	for _, f := range []struct {
		name     string
		v        *string
		optional bool
	}{{"name", &r.Name, false}, {"email", &r.Email, false}, {"address1", &r.Address1, false}, {"address2", &r.Address2, true},
		{"city", &r.City, false}, {"state", &r.State, false}, {"zip", &r.Zip, false}} {
		*f.v = strings.TrimSpace(*f.v)
		if *f.v == "" && !f.optional {
			return "ship_to." + f.name + " is missing"
		}
		if !utf8.ValidString(*f.v) || utf8.RuneCountInString(*f.v) > 100 || strings.ContainsFunc(*f.v, unicode.IsControl) {
			return "ship_to." + f.name + " must be plain text of at most 100 characters"
		}
	}
	if a, err := mail.ParseAddress(r.Email); err != nil || a.Address != r.Email {
		return "ship_to.email is not an email address"
	}
	if !statePattern.MatchString(r.State) || !zipPattern.MatchString(r.Zip) {
		return "ship_to needs a two-letter US state and a US zip code: orders ship within the United States only"
	}
	return ""
}

func (r Recipient) fields() map[string]any {
	return map[string]any{"name": r.Name, "email": r.Email, "address1": r.Address1, "address2": r.Address2,
		"city": r.City, "state": r.State, "zip": r.Zip}
}

// address is the recipient as Printify takes it; the email stays here.
func (r Recipient) address() printorder.Address {
	first, last := splitName(r.Name)
	return printorder.Address{FirstName: first, LastName: last, Country: "US", Region: r.State,
		Address1: r.Address1, Address2: r.Address2, City: r.City, Zip: r.Zip}
}

// BusyError is a refusal that passes on its own; routes answer it with Retry-After.
type BusyError struct {
	Msg     string
	Limited bool // too many requests, rather than a service that is down
}

func (e *BusyError) Error() string { return e.Msg }

// perMinute limits how often something is done, over everybody.
type perMinute struct {
	mu   sync.Mutex
	done []time.Time
}

// take says whether it may be done once more now, and counts it if so.
func (p *perMinute) take(now time.Time, most int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for len(p.done) > 0 && now.Sub(p.done[0]) >= time.Minute {
		p.done = p.done[1:]
	}
	if len(p.done) >= most {
		return false
	}
	p.done = append(p.done, now)
	return true
}

// printProducts are the printed products, as Products lists them.
func (s *Shop) printProducts(all []entry.Entry, orders []*order) []any {
	open, _ := shop.StoreOpen(all)
	var out []any
	for _, l := range shop.Listings(all) {
		v := s.productView(l.Product, l.Map(), orders)
		v["listed"] = l.Listed && open
		if v["listed"] == false || v["available"].(int64) < 0 {
			v["available"] = int64(0)
		}
		out = append(out, v)
	}
	return out
}

// sellable is a printed product that can be ordered now, with the cost limit in force and the seq
// that set it. Callers hold s.mu.
func (s *Shop) sellable(id string) (l shop.Listing, limit int64, limitSeq int, err error) {
	all := s.Office.Store.All()
	orders := readOrders(all)
	for _, x := range shop.Listings(all) {
		if x.ID == id {
			l = x
		}
	}
	limit, limitSeq, hasLimit := approval.ShopLimit(all, approval.WalletMaxCost)
	open, _ := shop.StoreOpen(all)
	switch {
	case l.ID == "":
		err = &UserError{fmt.Sprintf("no product %q", id)}
	case !open:
		err = &UserError{"the store is closed to new orders"}
	case !l.Listed:
		err = &UserError{"this product is no longer for sale"}
	case !hasLimit:
		err = &UserError{"printed products are not on sale yet: no cost limit is set"}
	case openOf(orders, shop.PrintKind) >= s.MaxOpen:
		err = &UserError{"too many orders are waiting for payment; try again later"}
	case s.productView(l.Product, l.Map(), orders)["available"].(int64) <= 0:
		err = &UserError{"sold out"}
	}
	return l, limit, limitSeq, err
}

// PlacePrintOrder opens an order for a printed product, once Printify has said what it would cost.
// The shop is not locked while Printify answers, so a slow answer holds nobody else up. There is no
// status token: what the buyer typed in is never sent back out.
func (s *Shop) PlacePrintOrder(listingID string, to Recipient) (map[string]any, error) {
	w := s.Wallet
	if w == nil {
		return nil, &UserError{"printed products are not on sale"}
	}
	if why := to.tidy(); why != "" {
		return nil, &UserError{why}
	}
	s.mu.Lock()
	l, _, _, err := s.sellable(listingID)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if !w.quotes.take(s.now(), w.QuotesPerMinute) {
		return nil, &BusyError{"many people are ordering; try again in a minute", true}
	}
	cost, err := w.Printer.Quote(to.address(), l.VendorID, l.Variant)
	var pe *printorder.Error
	switch {
	case errors.Is(err, printorder.ErrUnavailable):
		return nil, &UserError{"our printer cannot make or ship this product now"}
	case errors.As(err, &pe) && !pe.Retryable() && pe.Status != http.StatusUnauthorized && pe.Status != http.StatusForbidden:
		return nil, &UserError{"our printer cannot ship to that address; check it and try again"}
	case err != nil:
		return nil, &BusyError{"our printer cannot price this order now; try again in a minute", false}
	}
	// Printify's quote has no tax: set some aside, rounded up, so that a paid order fits the limit.
	cost.Tax = ((cost.Item+cost.Shipping)*w.TaxPercent + 99) / 100

	s.mu.Lock()
	defer s.mu.Unlock()
	l, limit, limitSeq, err := s.sellable(listingID) // it may have changed while Printify answered
	if err != nil {
		return nil, err
	}
	if cost.Total() > limit {
		return nil, &UserError{"making and shipping this order would cost more than the store allows, so it cannot be sold"}
	}
	ship := to.fields()
	text, err := jcs.Marshal(ship)
	if err != nil {
		return nil, err
	}
	view, _, err := s.openOrder(map[string]any{"kind": shop.PrintKind, "id": l.ID, "title": l.Title, "price_cents": l.PriceCents,
		"product_seq": l.ProductSeq, "authorization_seq": l.AuthorizationSeq, "listed_seq": l.ListedSeq,
		"printify_product_id": l.VendorID, "variant_id": l.Variant}, l.PriceCents, map[string]any{"ship_to": ship},
		func(id string) map[string]any {
			return map[string]any{"ship_to": s.Vault.Withheld(id, "ship_to", string(text)),
				"quote": map[string]any{"item_cents": cost.Item, "shipping_cents": cost.Shipping,
					"tax_allowance_cents": cost.Tax, "total_cents": cost.Total(), "limit_cents": limit, "limit_seq": limitSeq}}
		})
	return view, err
}

// recipient reads an order's recipient back, with a withheld marker of it and what opens it, for
// the encrypted private file of the entry that needs it.
func (s *Shop) recipient(orderID string) (to Recipient, marker map[string]any, part *priv.Part, err error) {
	rec, err := s.Vault.Load(orderID)
	if err != nil {
		return to, nil, nil, err
	}
	b, _ := json.Marshal(rec["ship_to"])
	if err := json.Unmarshal(b, &to); err != nil || to.Name == "" {
		return to, nil, nil, errors.New("no recipient in the private record")
	}
	marker, opening, err := priv.Commit(to.fields())
	if err != nil {
		return to, nil, nil, err
	}
	return to, marker, &priv.Part{Openings: []map[string]any{opening}}, nil
}

// recordPaid logs a printed order's result: paid. Fulfill takes it from there.
func (s *Shop) recordPaid(o *order, p *payment) error {
	out := map[string]any{"paid": true, "payment": s.paymentView(o, p)}
	if over := new(big.Int).Sub(p.total, o.amount); over.Cmp(shop.OwedFrom) >= 0 {
		out["owes"] = "a refund of " + shop.FormatUSDC(over) + " " + s.TokenName + ": the buyer paid " +
			shop.FormatUSDC(p.total) + " for an order of " + shop.FormatUSDC(o.amount)
	}
	return s.paidResult(o, p, out)
}

// partPaid adds to an expiring order's result what it did receive, which the buyer is owed: the
// transfers the scan counted, if any, and what the address holds beyond them.
func (s *Shop) partPaid(o *order, p *payment, uncounted *big.Int, out map[string]any) *priv.Part {
	if p == nil {
		p = &payment{total: new(big.Int), txs: []any{}}
	}
	out["payment"] = s.paymentView(o, p)
	total, where := p.total, ""
	if uncounted.Cmp(shop.OwedFrom) >= 0 {
		total = new(big.Int).Add(total, uncounted)
		out["uncounted_base_units"] = uncounted.String()
		where = "; the office found no transfer for " + shop.FormatUSDC(uncounted) + " of it, so look up who sent it on the chain"
	}
	if total.Cmp(shop.OwedFrom) < 0 {
		return nil
	}
	out["needs"] = "a refund or a person: the buyer paid " + shop.FormatUSDC(total) + " of " + shop.FormatUSDC(o.amount) +
		" " + s.TokenName + " before the order expired" + where
	_, marker, part, err := s.recipient(o.id)
	if err != nil {
		return nil // the payer's wallet is in the payment or on the chain, and that is enough to refund
	}
	out["ship_to"] = marker
	return part
}

// printStatus adds a printed order's state to its public view.
func printStatus(all []entry.Entry, id string, view map[string]any) {
	for _, x := range shop.Sales(all) {
		if x.OrderID != id {
			continue
		}
		view["status"] = x.State
		if x.Needs != "" {
			view["needs"] = x.Needs
		}
		if x.PrintSeq > 0 {
			view["print"] = map[string]any{"intent_seq": x.PrintSeq}
		}
	}
}

// printProblem says what went wrong with Printify without repeating its words: an error from it can
// quote the buyer's address back.
func printProblem(err error) string {
	var pe *printorder.Error
	var ne net.Error
	switch {
	case errors.As(err, &pe):
		return fmt.Sprintf("Printify answered %d (%s)", pe.Status, http.StatusText(pe.Status))
	case errors.As(err, &ne):
		return "Printify did not answer"
	}
	return err.Error()
}

// Fulfill places a print order for every paid order that has none yet. One that fails is logged as
// needing a person and the next goes on; nothing is tried twice unless the manager records a retry.
func (s *Shop) Fulfill() error {
	if s.Wallet == nil {
		return nil
	}
	s.Wallet.printMu.Lock()
	defer s.Wallet.printMu.Unlock()
	var errs []error
	for i, o := range shop.Sales(s.Office.Store.All()) {
		if o.State != shop.SalePaid && !o.PrintOpen {
			continue
		}
		o = shop.Sales(s.Office.Store.All())[i] // it may have been settled while the last one was placed
		switch {
		case o.PrintOpen:
			errs = append(errs, s.closeLostPrint(o))
		case o.State == shop.SalePaid:
			errs = append(errs, s.printSale(o))
		}
	}
	return errors.Join(errs...)
}

func printExternalID(orderID string) string { return "coeternal-shop-" + orderID } // 31 characters; Printify allows 32

func unsureNeeds(orderID string) string {
	return shop.NeedsRefund + " that the office knows of; look in Printify for external id " + printExternalID(orderID) + " first"
}

// closeLostPrint completes a print order whose result was never written: the office stopped
// mid-call, so Printify may or may not have the order.
func (s *Shop) closeLostPrint(o *shop.Sale) error {
	_, err := s.Office.append(map[string]any{"kind": "result", "operation": "create", "action": shop.PrintAction, "role": "service",
		"system": printSystem, "via": s.Wallet.Printer.Host(), "outcome": "unknown",
		"refers_to": map[string]any{"seq": o.PrintSeq, "relation": "completes"},
		"output": map[string]any{"order_id": o.OrderID, "error": "the office stopped before Printify's answer was recorded",
			"needs": unsureNeeds(o.OrderID)}})
	return err
}

func (s *Shop) printSale(o *shop.Sale) error {
	ext := printExternalID(o.OrderID)
	job := printJob{action: shop.PrintAction, orderID: o.OrderID, externalID: ext, label: "wallet order " + o.OrderID,
		follows: o.PaidSeq, product: o.VendorID, variant: o.Variant, say: printProblem,
		input: map[string]any{"external_id": ext}}
	to, marker, part, err := s.recipient(o.OrderID)
	if err != nil {
		job.refused = errors.New("the buyer's address could not be read from the private record")
	} else {
		job.addr, job.part, job.input["ship_to"] = to.address(), part, marker
	}
	job.more = func(outcome, printifyID string) map[string]any {
		switch outcome {
		case "success":
			return s.confirmPrint(o, printifyID)
		case "unknown":
			return map[string]any{"needs": unsureNeeds(o.OrderID)}
		}
		return map[string]any{"needs": shop.NeedsRefund}
	}
	return s.Office.placePrint(s.Wallet.Printer, job)
}

// confirmPrint reads a new print order back: what it really costs, and that it waits on hold.
func (s *Shop) confirmPrint(o *shop.Sale, printifyID string) map[string]any {
	status, cost, err := s.Wallet.Printer.Order(printifyID)
	if err != nil {
		return map[string]any{"status": "not read back",
			"needs": "a person: Printify took the order, but its status and cost could not be read back (" + printProblem(err) + ")"}
	}
	out := map[string]any{"status": status, "cost": map[string]any{"item_cents": cost.Item, "shipping_cents": cost.Shipping,
		"tax_cents": cost.Tax, "total_cents": cost.Total()}}
	switch {
	case status != "on-hold" && status != "pending":
		out["needs"] = fmt.Sprintf("a person: Printify shows the order as %q, not on hold", status)
	case cost.Item <= 0:
		out["needs"] = "a person: Printify did not say what the order costs; look there before sending it to production"
	case cost.Total() > o.LimitCents:
		out["needs"] = fmt.Sprintf("a person: it costs %d cents, above the limit of %d it was sold under; it is on hold and not charged",
			cost.Total(), o.LimitCents)
	}
	return out
}

// NeedsAttention lists the printed orders a person must look at, for /identity. While the wallet
// store is off nobody prints, so the paid orders that wait for it are listed too. It needs only the
// log, so it works with no shop at all.
func NeedsAttention(all []entry.Entry, storeOn bool) []any {
	out := []any{}
	for _, x := range shop.Sales(all) {
		needs := x.Needs
		if x.State == shop.SalePaid && !storeOn {
			needs = strings.TrimSuffix(shop.NeedsRefund+", and the wallet store is off; turned on again, it places the order; "+needs, "; ")
		}
		if needs != "" {
			out = append(out, map[string]any{"order_id": x.OrderID, "seq": x.Seq, "needs": needs})
		}
	}
	return out
}

// walletView is the wallet store's setup and state, for /identity.
func (s *Shop) walletView() map[string]any {
	all := s.Office.Store.All()
	open, seq := shop.StoreOpen(all)
	v := map[string]any{"enabled": true, "open": open, "printer": s.Wallet.Printer.Host(), "tax_percent": s.Wallet.TaxPercent,
		"quotes_per_minute": s.Wallet.QuotesPerMinute, "payments_per_minute": s.Wallet.PaymentsPerMinute, "needs_attention": NeedsAttention(all, true)}
	if seq >= 0 {
		v["decision_seq"] = seq
	}
	if limit, at, ok := approval.ShopLimit(all, approval.WalletMaxCost); ok {
		v["cost_limit"] = map[string]any{"cents": limit, "seq": at}
	}
	checkout := map[string]any{"address": s.Wallet.Checkout.Hex()}
	s.Wallet.statusMu.Lock()
	for k, x := range s.Wallet.status {
		if x != nil {
			checkout[k] = x
		}
	}
	s.Wallet.statusMu.Unlock()
	v["checkout_account"] = checkout
	return v
}
