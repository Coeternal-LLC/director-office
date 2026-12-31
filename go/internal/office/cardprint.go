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
	name := strings.Fields(ci.ShippingDetails.Name)
	if len(name) == 0 {
		return printorder.Address{}, false
	}
	first, last := strings.Join(name[:len(name)-1], " "), name[len(name)-1]
	if first == "" {
		first = last
	}
	return printorder.Address{FirstName: first, LastName: last, Country: "US", Region: a.State,
		Address1: a.Line1, Address2: a.Line2, City: a.City, Zip: a.PostalCode}, true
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
	follows := map[string]any{"seq": o.PaidSeq, "relation": "follows"}
	addr, ok := shipTo(s)
	input := map[string]any{"order_id": id, "product_id": o.PrintProduct, "variant_id": o.PrintVariant,
		"quantity": 1, "hold": "manual approval; not sent to production"}
	var part *priv.Part
	if ok {
		marker, opening, err := priv.Commit(map[string]any{"first_name": addr.FirstName, "last_name": addr.LastName,
			"address1": addr.Address1, "address2": addr.Address2, "city": addr.City, "region": addr.Region,
			"zip": addr.Zip, "country": addr.Country})
		if err != nil {
			return err
		}
		input["ship_to"], part = marker, &priv.Part{Openings: []map[string]any{opening}}
	}
	intent, err := c.Office.appendP(map[string]any{"kind": "intent", "operation": "create", "action": CardPrintAction,
		"role": "service", "system": printSystem, "via": c.Printer.Host(), "outcome": "pending", "reference": id,
		"refers_to": follows, "input": input}, part)
	if err != nil {
		return err
	}
	iseq, _ := entry.Int(intent["seq"])
	done := map[string]any{"kind": "result", "operation": "create", "action": CardPrintAction, "role": "service",
		"system": printSystem, "via": c.Printer.Host(), "refers_to": map[string]any{"seq": iseq, "relation": "completes"}}
	var perr error
	var pid string
	if !ok {
		perr = errors.New("the session has no complete US shipping address")
	} else {
		pid, perr = c.Printer.CreateOrder(strings.TrimPrefix(id, "co_"), "card "+id, addr, o.PrintProduct, o.PrintVariant)
	}
	var pe *printorder.Error
	var ne net.Error
	switch {
	case perr == nil:
		done["outcome"], done["reference"] = "success", pid
		done["output"] = map[string]any{"order_id": id, "printify_order_id": pid, "status": "on hold"}
	case errors.As(perr, &ne) || errors.As(perr, &pe) && pe.Retryable():
		done["outcome"] = "unknown" // Printify may have taken it; a person checks by external id
		done["output"] = map[string]any{"order_id": id, "error": perr.Error()}
	default:
		done["outcome"] = "failure"
		done["output"] = map[string]any{"order_id": id, "error": perr.Error()}
	}
	if _, err := c.Office.append(done); err != nil {
		return err
	}
	if perr != nil {
		return fmt.Errorf("print order for %s: %w", id, perr)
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
