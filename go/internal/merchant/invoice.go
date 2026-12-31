package merchant

import (
	"context"
	"encoding/json"
	"github.com/Coeternal-LLC/director-office/go/internal/action"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/stripe"
)

type invoiceRequest struct {
	Action   string `json:"action"`
	Order    string `json:"order_id"`
	Terms    string `json:"terms_sha256"`
	Customer string `json:"customer"`
	Price    string `json:"price_id"`
	Product  string `json:"product_id"`
	Subtotal int64  `json:"subtotal_cents"`
	Total    int64  `json:"total_cents"`
	Invoice  string `json:"invoice_id,omitempty"`
	Nonce    string `json:"nonce,omitempty"`
}

func (s *service) invoice(ctx context.Context, raw json.RawMessage, run action.Run) (any, error) {
	var q invoiceRequest
	if s.processor == nil || !exact(raw, &q) || !slug.MatchString(q.Order) || !digest.MatchString(q.Terms) || q.Subtotal < 50 || q.Total < q.Subtotal || q.Total > 99999999 {
		return nil, denied
	}
	p := action.Plan{Capability: "1.12", Operation: q.Action, Company: "spirit", Account: s.account, Payload: q}
	if q.Action == "invoice" {
		if q.Invoice != "" || q.Nonce != "" {
			return nil, denied
		}
		p.Key, _ = jcs.Hash([]string{"coeternal/invoice/v1", s.account, q.Order})
	} else if !slug.MatchString(q.Nonce) || !slug.MatchString(q.Invoice) {
		return nil, denied
	}
	return run(p, func(id string) (any, error) {
		check := func() error { return action.Check(ctx, id) }
		if check() != nil {
			return nil, denied
		}
		return s.processor.Bill(q.bill(s.account), q.Invoice, p.Key, check)
	})
}

func (q invoiceRequest) bill(account string) stripe.Invoice {
	return stripe.Invoice{Account: account, Order: q.Order, Terms: q.Terms, Customer: q.Customer, Price: q.Price, Product: q.Product, Subtotal: q.Subtotal, Total: q.Total}
}
