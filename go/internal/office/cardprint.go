package office

// Print orders for paid card sales. Each paid order gets at most one print order, to the address
// the buyer gave at checkout:
//   - intent "card print order" (operation create), following the "card order paid" entry, with the
//     Printify product and variant recorded at order time; the address goes to the private file
//   - result completing it: the Printify order id, or why not
//
// Orders are only created, never sent to production: the shop must be set to manual order
// approval, so they wait on hold, uncharged, for a person (or a later reviewed step) to send them.
// The office only turns this on when PRINTIFY_MANUAL_APPROVAL=on says a person has checked that.
//
// An intent whose result never came back is left alone: whether Printify took the order is then
// for a person to check, not for a retry to guess.

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/printorder"
	priv "github.com/Coeternal-LLC/director-office/go/internal/private"
	"github.com/Coeternal-LLC/director-office/go/internal/stripe"
)

const (
	CardPrintAction = "card print order"
	printSystem     = "Printify"
	// Stripe price metadata naming what a price prints.
	PrintProductKey = "printify_product_id"
	PrintVariantKey = "printify_variant_id"
)

// CardPrinter places one print order; go/internal/printorder.Client is one.
type CardPrinter interface {
	CreateOrder(externalID, label string, a printorder.Address, productID string, variantID int64) (string, error)
	Host() string
}

// printTarget reads the Printify product and variant from a price's metadata.
func printTarget(md map[string]string) (string, int64, bool) {
	p := md[PrintProductKey]
	v, err := strconv.ParseInt(md[PrintVariantKey], 10, 64)
	if p == "" || len(p) > 64 || strings.ContainsAny(p, "/?#% .") || err != nil || v <= 0 {
		return "", 0, false
	}
	return p, v, true
}

// shipTo is the session's shipping address as Printify takes it, US only.
func shipTo(s *stripe.Session) (printorder.Address, bool) {
	ci := s.CollectedInformation
	if ci == nil || ci.ShippingDetails == nil || ci.ShippingDetails.Address == nil {
		return printorder.Address{}, false
	}
	a := ci.ShippingDetails.Address
	if a.Country != "US" || a.Line1 == "" || a.City == "" || a.PostalCode == "" || a.State == "" {
		return printorder.Address{}, false
	}
	first, last := splitName(ci.ShippingDetails.Name)
	if first == "" {
		return printorder.Address{}, false
	}
	return printorder.Address{FirstName: first, LastName: last, Country: "US", Region: a.State,
		Address1: a.Line1, Address2: a.Line2, City: a.City, Zip: a.PostalCode}, true
}

// splitName is a name as Printify takes it, first and last; a single name is both.
func splitName(full string) (first, last string) {
	name := strings.Fields(full)
	if len(name) == 0 {
		return "", ""
	}
	first, last = strings.Join(name[:len(name)-1], " "), name[len(name)-1]
	if first == "" {
		first = last
	}
	return first, last
}

// printOrder places the print order for a paid order, once. Callers hold c.mu.
func (c *Cards) printOrder(id string, s *stripe.Session) error {
	o := CardOrders(c.Office.Store.All())[id]
	if o == nil || o.State != "paid" || !o.PaidOK || o.PrintSeq != 0 {
		return nil // not paid in full, or already attempted
	}
	if o.PrintProduct == "" || o.PrintVariant <= 0 {
		return nil // sold before printing was on: a person handles it
	}
	addr, ok := shipTo(s)
	job := printJob{action: CardPrintAction, orderID: id, externalID: strings.TrimPrefix(id, "co_"), label: "card " + id,
		follows: o.PaidSeq, addr: addr, product: o.PrintProduct, variant: o.PrintVariant, say: error.Error}
	if ok {
		marker, opening, err := priv.Commit(map[string]any{"first_name": addr.FirstName, "last_name": addr.LastName,
			"address1": addr.Address1, "address2": addr.Address2, "city": addr.City, "region": addr.Region,
			"zip": addr.Zip, "country": addr.Country})
		if err != nil {
			return err
		}
		job.input, job.part = map[string]any{"ship_to": marker}, &priv.Part{Openings: []map[string]any{opening}}
	} else {
		job.refused = errors.New("the session has no complete US shipping address")
	}
	return c.Office.placePrint(c.Printer, job)
}

// printJob is one print order to place for a paid sale, by card or from a wallet.
type printJob struct {
	action     string // the log action of its intent and result
	orderID    string // the sale it is for
	externalID string // names the sale in Printify, at most 32 characters
	label      string
	follows    int // seq of the entry that recorded the payment
	addr       printorder.Address
	product    string
	variant    int64
	input      map[string]any // added to the intent: the withheld address, say
	part       *priv.Part     // what the intent withholds
	refused    error          // set when it cannot be placed at all: logged as a failure, Printify is not called
	say        func(error) string
	// more, when set, adds to the result's output.
	more func(outcome, printifyID string) map[string]any
}

// placePrint logs the intent, places the order and logs how it went.
func (o *Office) placePrint(p CardPrinter, j printJob) error {
	input := map[string]any{"order_id": j.orderID, "product_id": j.product, "variant_id": j.variant,
		"quantity": 1, "hold": "manual approval; not sent to production"}
	for k, v := range j.input {
		input[k] = v
	}
	intent, err := o.appendP(map[string]any{"kind": "intent", "operation": "create", "action": j.action,
		"role": "service", "system": printSystem, "via": p.Host(), "outcome": "pending", "reference": j.orderID,
		"refers_to": map[string]any{"seq": j.follows, "relation": "follows"}, "input": input}, j.part)
	if err != nil {
		return err
	}
	iseq, _ := entry.Int(intent["seq"])
	done := map[string]any{"kind": "result", "operation": "create", "action": j.action, "role": "service",
		"system": printSystem, "via": p.Host(), "refers_to": map[string]any{"seq": iseq, "relation": "completes"}}
	var pid string
	perr := j.refused
	if perr == nil {
		pid, perr = p.CreateOrder(j.externalID, j.label, j.addr, j.product, j.variant)
	}
	var pe *printorder.Error
	var ne net.Error
	outcome, out := "success", map[string]any{"order_id": j.orderID}
	switch {
	case perr == nil:
		done["reference"] = pid
		out["printify_order_id"], out["status"] = pid, "on hold"
	case errors.As(perr, &ne) || errors.Is(perr, printorder.ErrAnswer) || errors.As(perr, &pe) && pe.Retryable():
		outcome = "unknown" // Printify may have taken it; a person checks by external id
		out["error"] = j.say(perr)
	default:
		outcome = "failure"
		out["error"] = j.say(perr)
	}
	if j.more != nil {
		for k, v := range j.more(outcome, pid) {
			out[k] = v
		}
	}
	done["outcome"], done["output"] = outcome, out
	if _, err := o.append(done); err != nil {
		return err
	}
	if perr != nil {
		return fmt.Errorf("print order for %s: %s", j.orderID, j.say(perr))
	}
	return nil
}

// PrintPending places print orders for paid orders that have none yet (for example, when the
// office stopped between recording a payment and placing its print order). It returns how many it
// placed.
func (c *Cards) PrintPending() (int, error) {
	if c.Printer == nil {
		return 0, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	var errs []error
	for id, o := range CardOrders(c.Office.Store.All()) {
		if o.State != "paid" || !o.PaidOK || o.PrintSeq != 0 || o.PrintProduct == "" || o.SessionID == "" {
			continue
		}
		s, err := c.Stripe.GetCheckoutSession(o.SessionID)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if s.OrderID() != id {
			continue
		}
		if err := c.printOrder(id, s); err != nil {
			errs = append(errs, err)
			continue
		}
		n++
	}
	return n, errors.Join(errs...)
}
