// Package certificate lets the manager create certificate products: digital certificates the
// office's shop sells for testnet USDC and issues as signed company log entries. Nothing is
// printed or shipped.
//
// A product can only be created from a Director decision that authorized exactly it, once. The
// check is here in code, against the company log; the manager's notes only explain it.
//
// Settings: SHOP=testnet turns it on (the same switch as the shop, cmd/director-office/shop.go).
package certificate

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Coeternal-LLC/director-office/internal/shop"
	"github.com/Coeternal-LLC/director-office/internal/tools"
)

func init() { tools.Register("certificate", New) }

type Toolset struct {
	log tools.LogReader
}

// New builds the toolset; it is off unless SHOP=testnet.
func New(env tools.Env) (tools.Toolset, string, error) {
	switch env("SHOP") {
	case "", "off":
		return nil, "SHOP is not set to testnet", nil
	case "testnet":
		return &Toolset{}, "", nil
	}
	return nil, "", fmt.Errorf("SHOP: want testnet or off; selling for real money is its own reviewed change")
}

func (t *Toolset) UseLog(l tools.LogReader) { t.log = l }

func (t *Toolset) Name() string   { return "certificate" }
func (t *Toolset) System() string { return "company shop (testnet)" }
func (t *Toolset) Host() string   { return "director-office" }

func (t *Toolset) Notes() string {
	return "You can create a certificate product only from a Director decision that authorized it. Read it first with " +
		"read_authorization, then pass that decision's log seq as authorization_seq, with the title, price and supply " +
		"exactly as the Director approved them. Follow any conditions in the Director's answer. " +
		"Each authorization creates one product. Once created, the office's shop sells it for testnet USDC and " +
		"issues each certificate itself; you do not handle orders or payments."
}

func (t *Toolset) Specs() []tools.Spec {
	return []tools.Spec{
		{Name: "create_certificate_product", Operation: "create",
			Description: "Create a certificate product from a Director authorization. Title, price and supply must match what the Director authorized.",
			Params: map[string]any{"authorization_seq": tools.Integer("Log seq of the Director's decision that authorized this product"),
				"title": tools.String("Product title, as authorized"), "price_cents": tools.Integer("Price in US cents, as authorized"),
				"max_supply": tools.Integer("How many certificates may be sold, as authorized")},
			Required: []string{"authorization_seq", "title", "price_cents", "max_supply"}},
		{Name: "read_authorization", Operation: "read",
			Description: "Read the product the Director authorized in its decision at a log seq: title, description, price and supply, and the Director's answer with any conditions. Says why if that seq is not a usable authorization.",
			Params:      map[string]any{"authorization_seq": tools.Integer("Log seq of the Director's decision")},
			Required:    []string{"authorization_seq"}},
		{Name: "list_certificate_products", Operation: "read",
			Description: "List the certificate products created so far."},
	}
}

func (t *Toolset) Run(c tools.Call) (tools.Result, error) {
	if t.log == nil {
		return tools.Result{}, fmt.Errorf("certificate: the company log is not available")
	}
	all := t.log.All()
	switch c.Name {
	case "list_certificate_products":
		var list []any
		ps := shop.Products(all)
		ids := make([]string, 0, len(ps))
		for id := range ps {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			m := ps[id].Map()
			m["product_seq"] = ps[id].ProductSeq
			list = append(list, m)
		}
		return tools.Result{Output: map[string]any{"products": list}}, nil
	case "read_authorization":
		seq, ok := tools.Int(c.Args, "authorization_seq")
		if !ok {
			return tools.Result{}, fmt.Errorf("authorization_seq must be a whole number")
		}
		prop, err := shop.Authorized(all, int(seq))
		if err != nil {
			return tools.Result{}, err
		}
		out, _ := all[seq]["output"].(map[string]any)
		return tools.Result{Output: map[string]any{"authorization_seq": seq, "proposal": prop,
			"problems": shop.CheckProposal(prop), "director_answer": out["content"]}}, nil
	case "create_certificate_product":
		seq, ok := tools.Int(c.Args, "authorization_seq")
		if !ok {
			return tools.Result{}, fmt.Errorf("authorization_seq must be a whole number")
		}
		prop, err := shop.Authorized(all, int(seq))
		if err != nil {
			return tools.Result{}, err
		}
		if p := shop.CheckProposal(prop); len(p) > 0 {
			return tools.Result{}, fmt.Errorf("the authorized proposal is not sellable: %s", strings.Join(p, "; "))
		}
		price, _ := tools.Int(prop, "price_cents")
		supply, _ := tools.Int(prop, "max_supply")
		var mismatch []string
		if tools.Str(c.Args, "title") != tools.Str(prop, "title") {
			mismatch = append(mismatch, fmt.Sprintf("title %q (authorized %q)", tools.Str(c.Args, "title"), tools.Str(prop, "title")))
		}
		if n, ok := tools.Int(c.Args, "price_cents"); !ok || n != price {
			mismatch = append(mismatch, fmt.Sprintf("price_cents %v (authorized %d)", c.Args["price_cents"], price))
		}
		if n, ok := tools.Int(c.Args, "max_supply"); !ok || n != supply {
			mismatch = append(mismatch, fmt.Sprintf("max_supply %v (authorized %d)", c.Args["max_supply"], supply))
		}
		if len(mismatch) > 0 {
			return tools.Result{}, fmt.Errorf("does not match the authorization at seq %d: %s", seq, strings.Join(mismatch, "; "))
		}
		if len(c.IdempotencyKey) < 12 {
			return tools.Result{}, fmt.Errorf("certificate: missing idempotency key")
		}
		p := shop.Product{ID: "cert-" + c.IdempotencyKey[:12], Title: tools.Str(prop, "title"),
			Description: tools.Str(prop, "description"), PriceCents: price, MaxSupply: supply, AuthorizationSeq: seq}
		return tools.Result{Output: map[string]any{"product": p.Map()}}, nil
	}
	return tools.Result{}, fmt.Errorf("no such tool %q", c.Name)
}
