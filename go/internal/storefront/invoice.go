package storefront

import (
	"regexp"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/shop"
)

// These match the Base Sepolia-only shop served by the Office.
const (
	chain     = 84532
	testToken = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
)

type sequence struct{ product, authorization uint64 }

func seq(p map[string]any) (sequence, bool) {
	a, ok := entry.Int(p["product_seq"])
	b, ok2 := entry.Int(p["authorization_seq"])
	return sequence{uint64(a), uint64(b)}, ok && ok2
}

// Compare the complete offer before accepting a test certificate. The
// in-process shop already supplies the shared notice and payment rule.
func preflight(products []any, o Offer) (sequence, error) {
	var out sequence
	found := false
	for _, v := range products {
		item, err := jcs.Plain(v)
		p, ok := item.(map[string]any)
		if err != nil || !ok {
			return sequence{}, invalid
		}
		if p["id"] != o.ProductID {
			continue
		}
		available, availableOK := entry.Int(p["available"])
		limit, limitOK := entry.Int(p["max_supply"])
		if found || p["kind"] != "certificate" || p["notice"] != shop.Notice || p["listed"] != true ||
			!availableOK || available == 0 || p["price_cents"] != float64(o.PriceCents) ||
			p["chain_id"] != float64(chain) || p["token"] != testToken || p["title"] != o.Title ||
			p["description"] != o.Description || !limitOK || limit < int(o.MaxSupply) {
			return sequence{}, invalid
		}
		out, found = seq(p)
		if !found {
			return sequence{}, invalid
		}
	}
	if !found {
		return sequence{}, invalid
	}
	return out, nil
}

var invoiceID = regexp.MustCompile(`^[a-f0-9]{16}$`)

func validInvoice(i Invoice, r Receipt) bool {
	p := i.Pay
	address, err := eth.ParseAddress(p.To)
	expiry, timeErr := time.Parse(time.RFC3339, i.ExpiresAt)
	amount := shop.BaseUnits(int64(r.PriceCents))
	return r.Kind == Certificate && r.Currency == TestUSDC && invoiceID.MatchString(i.OrderID) &&
		p.ChainID == chain && p.Token == testToken && err == nil && address != [20]byte{} && eth.ChecksumAddress(address) == p.To &&
		p.AmountBaseUnits == amount.String() && p.Amount == shop.FormatUSDC(amount)+" USDC" &&
		timeErr == nil && expiry.Unix() > r.AcceptedAt
}

func parseInvoice(raw map[string]any, r Receipt) (Invoice, string, error) {
	plain, err := jcs.Plain(raw)
	v, ok := plain.(map[string]any)
	if err != nil || !ok {
		return Invoice{}, "", invalid
	}
	p, _ := v["product"].(map[string]any)
	ref, hasRefs := seq(p)
	n, hasSeq := entry.Int(v["order_seq"])
	if v["payment_rule"] != shop.PaymentRule() || p["id"] != r.ProductID || p["title"] != r.Title ||
		p["price_cents"] != float64(r.PriceCents) || !hasRefs || !hasSeq {
		return Invoice{}, "", invalid
	}
	// Never propagate the upstream status token, inscription, or metadata.
	i := Invoice{OrderID: entry.Str(v["order_id"]), OrderSeq: uint64(n), ProductSeq: ref.product,
		AuthorizationSeq: ref.authorization, ExpiresAt: entry.Str(v["expires_at"])}
	pay, err := jcs.Encode(v["pay"])
	if err != nil || !decode(pay, &i.Pay) || !validInvoice(i, r) {
		return Invoice{}, "", invalid
	}
	return i, entry.Str(v["status"]), nil
}

func (c *checkoutFlow) status(o Order) (Result, error) {
	if !validProjection(o) {
		return Result{}, invalid
	}
	r := o.Receipt
	v := Result{Status: "received", Receipt: r, Signature: o.Signature}
	if r.Currency == USD && o.Invoice == nil {
		if o.Expired {
			if r.PaymentUntil <= r.AcceptedAt || o.Cancellation != "" || o.Fulfilled {
				return Result{}, invalid
			}
			v.Status = "expired"
		}
		if o.Cancellation != "" {
			if o.Fulfilled || r.Kind != Print || (o.Cancellation != "cancelled" && o.Cancellation != "cancellation pending") {
				return Result{}, invalid
			}
			v.Status = o.Cancellation
		}
		if o.Fulfilled {
			switch r.Kind {
			case Certificate:
				v.Status = "issued"
			case Print:
				v.Status = "shipped"
			default:
				return Result{}, invalid
			}
		}
		return v, nil
	}
	if r.Currency != TestUSDC || r.Kind != Certificate || o.Fulfilled {
		return Result{}, invalid
	}
	v.Status = "checkout requires reconciliation"
	if o.Invoice == nil {
		return v, nil
	}
	v.Status = "checkout status unavailable"
	if c.test == nil || !validInvoice(*o.Invoice, r) {
		return v, nil
	}
	raw, err := c.test.Order(o.Invoice.OrderID, "")
	if err != nil {
		return v, nil
	}
	i, status, err := parseInvoice(raw, r)
	if err != nil || i != *o.Invoice {
		return v, nil
	}
	switch status {
	case "expired", "issued":
		v.Status = status
	case "awaiting payment":
		v = payable(v, i)
	}
	return v, nil
}

// A confirmed invoice can expire during a slow submission or lookup.
func payable(v Result, i Invoice) Result {
	end, _ := time.Parse(time.RFC3339, i.ExpiresAt)
	if time.Now().Before(end) {
		v.Status, v.Invoice = "awaiting payment", &i
	} else {
		v.Status, v.Invoice = "payment deadline passed", nil
	}
	return v
}
