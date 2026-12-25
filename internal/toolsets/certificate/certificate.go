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
	"github.com/Coeternal-LLC/director-office/internal/approval"
	"github.com/Coeternal-LLC/director-office/internal/entry"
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
		"issues each certificate itself; you do not handle orders or payments. " +
		"The shop prints this fixed notice on every listing and every certificate, and you cannot change it: \"" + shop.Notice + "\" " +
		"You can take a product off sale at any time with delist_certificate_product; orders already placed are still honored."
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
		{Name: "delist_certificate_product", Operation: "update",
			Description: "Take a certificate product off sale. It takes no new orders; orders already placed are still honored. Cannot be undone; a new authorization creates a new product.",
			Params:      map[string]any{"product_id": tools.String("The product's id"), "reason": tools.String("Why, in a sentence")},
			Required:    []string{"product_id", "reason"}},
		{Name: "list_certificate_products", Operation: "read",
			Description: "List the certificate products created so far."},
	}
}

// Facts is what the office can vouch for about a create_certificate_product call (tools.KnowsFacts), found
// the way the call itself finds it. About its other tools it knows nothing.
func (t *Toolset) Facts(c tools.Call) tools.Known {
	k := tools.Known{Facts: map[string]bool{}, Amounts: map[string]int64{}}
	if c.Name != "create_certificate_product" || t.log == nil {
		return k
	}
	all := t.log.All()
	if n, ok := tools.Int(c.Args, "price_cents"); ok && n >= 0 {
		k.Amounts["price"] = n
	}
	if n := certMaxPrice(all); n >= 0 {
		k.Amounts["max_price"] = n
	}
	seq, ok := tools.Int(c.Args, "authorization_seq")
	if !ok {
		k.Facts["approved"] = false // it cites none
		return k
	}
	prop, err := shop.Approved(all, int(seq))
	k.Facts["approved"] = err == nil
	if err == nil { // with no approval there is nothing to be spent or kept to
		k.Facts["approval_used"] = shop.MadeFrom(all, int(seq)) != ""
		k.Facts["terms_match"] = len(mismatches(c.Args, prop)) == 0
	}
	return k
}

// mismatches lists where a call's terms differ from the authorized proposal's.
func mismatches(args, prop map[string]any) []string {
	price, _ := tools.Int(prop, "price_cents")
	supply, _ := tools.Int(prop, "max_supply")
	var out []string
	if tools.Str(args, "title") != tools.Str(prop, "title") {
		out = append(out, fmt.Sprintf("title %q (authorized %q)", tools.Str(args, "title"), tools.Str(prop, "title")))
	}
	if n, ok := tools.Int(args, "price_cents"); !ok || n != price {
		out = append(out, fmt.Sprintf("price_cents %v (authorized %d)", args["price_cents"], price))
	}
	if n, ok := tools.Int(args, "max_supply"); !ok || n != supply {
		out = append(out, fmt.Sprintf("max_supply %v (authorized %d)", args["max_supply"], supply))
	}
	return out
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
			m["listed"] = !shop.Delisted(all)[id]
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
			"problems": shop.CheckProposal(prop, certMaxPrice(all)), "director_answer": out["content"],
			"shop_notice": map[string]any{"text": shop.Notice, "printed_on": []any{"listing", "certificate"}, "fixed_in_code": true},
			"delisting":   "available any time with delist_certificate_product"}}, nil
	case "delist_certificate_product":
		id := tools.Str(c.Args, "product_id")
		if _, ok := shop.Products(all)[id]; !ok {
			return tools.Result{}, fmt.Errorf("no product %q", id)
		}
		if shop.Delisted(all)[id] {
			return tools.Result{}, fmt.Errorf("product %s is already delisted", id)
		}
		reason := strings.TrimSpace(tools.Str(c.Args, "reason"))
		if reason == "" {
			return tools.Result{}, fmt.Errorf("reason is required")
		}
		return tools.Result{Output: map[string]any{"delisted": id, "reason": reason}}, nil
	case "create_certificate_product":
		seq, ok := tools.Int(c.Args, "authorization_seq")
		if !ok {
			return tools.Result{}, fmt.Errorf("authorization_seq must be a whole number")
		}
		prop, err := shop.Authorized(all, int(seq))
		if err != nil {
			return tools.Result{}, err
		}
		if p := shop.CheckProposal(prop, certMaxPrice(all)); len(p) > 0 {
			return tools.Result{}, fmt.Errorf("the authorized proposal is not sellable: %s", strings.Join(p, "; "))
		}
		price, _ := tools.Int(prop, "price_cents")
		supply, _ := tools.Int(prop, "max_supply")
		if mismatch := mismatches(c.Args, prop); len(mismatch) > 0 {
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

// certMaxPrice is the shop limit certificate_max_price_cents the manager set, or -1 if none is set.
func certMaxPrice(all []entry.Entry) int64 {
	if v, _, ok := approval.ShopLimit(all, approval.CertificateMaxPrice); ok {
		return v
	}
	return -1
}
