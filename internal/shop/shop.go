// Package shop holds what the certificate product's parts share: how a Director authorization
// and a product are read from the company log, the private record of what buyers write, and
// money formatting. The office's shop (internal/office/shop.go) sells; the certificate toolset
// (internal/toolsets/certificate) lets the manager create products.
//
// The log is the only catalog: a product exists when the manager's create_certificate_product
// call succeeded, and that call succeeds only against a Director decision that authorized
// exactly that product and has not been used before.
package shop

import (
	"fmt"
	"math/big"
	"strings"

	"github.com/Coeternal-LLC/director-office/internal/approval"
	"github.com/Coeternal-LLC/director-office/internal/entry"
)

const (
	// ProductAction is the log action of the manager's product creation.
	ProductAction = "manager tool: create_certificate_product"
	// DelistAction is the log action of the manager's delisting of a product.
	DelistAction = "manager tool: delist_certificate_product"
	// OrderAction is the log action of a shop order: intent when placed, result when paid or expired.
	OrderAction = "shop order"
	// ProposalKey is where a product proposal sits in a Director request's context.
	ProposalKey = "product_proposal"
	// CertificateFormat is the format of the certificate in a paid order's result.
	CertificateFormat = "coeternal.certificate/v1"
	OrderFormat       = "coeternal.shop.order/v1"

	// Notice is printed on every listing and certificate while the shop runs on testnet.
	Notice = "Sample certificate, testnet only: paid for with testnet USDC, it has no monetary value and confers no rights or standing."

	MaxSupply       = 100 // testnet cap, in code
	MaxInscription  = 280 // characters
	USDCDecimals    = 6
	centsToBaseUnit = 10000 // 10^(6-2)
)

// Product is one certificate product, as created in the log.
type Product struct {
	ID               string `json:"id"`
	Title            string `json:"title"`
	Description      string `json:"description"`
	PriceCents       int64  `json:"price_cents"`
	MaxSupply        int64  `json:"max_supply"`
	AuthorizationSeq int64  `json:"authorization_seq"`
	ProductSeq       int64  `json:"product_seq"` // seq of the result entry that created it
}

// Map is the product as the manager tool returns it (and the log records it).
func (p Product) Map() map[string]any {
	return map[string]any{"id": p.ID, "kind": "certificate", "title": p.Title, "description": p.Description,
		"price_cents": p.PriceCents, "max_supply": p.MaxSupply, "authorization_seq": p.AuthorizationSeq, "notice": Notice}
}

// Products returns every product created in the log, by id.
func Products(all []entry.Entry) map[string]Product {
	out := map[string]Product{}
	for _, e := range all {
		if e["kind"] != "result" || e["action"] != ProductAction || e["outcome"] != "success" {
			continue
		}
		out0, _ := e["output"].(map[string]any)
		res, _ := out0["result"].(map[string]any)
		pm, _ := res["product"].(map[string]any)
		p := Product{ID: entry.Str(pm["id"]), Title: entry.Str(pm["title"]), Description: entry.Str(pm["description"])}
		var ok1, ok2, ok3, ok4 bool
		p.PriceCents, ok1 = int64Of(pm["price_cents"])
		p.MaxSupply, ok2 = int64Of(pm["max_supply"])
		p.AuthorizationSeq, ok3 = int64Of(pm["authorization_seq"])
		p.ProductSeq, ok4 = int64Of(e["seq"])
		if p.ID != "" && ok1 && ok2 && ok3 && ok4 {
			out[p.ID] = p
		}
	}
	return out
}

func int64Of(v any) (int64, bool) {
	n, ok := entry.Int(v)
	return int64(n), ok
}

func init() {
	approval.RegisterKind("certificate",
		`Approves exactly one product, and only when the Director's DECISION line is exactly "authorize"; any other answer approves nothing.`,
		"The proposal sits in the request's context as product_proposal, with kind \"certificate\". create_certificate_product must repeat its title, price and supply exactly; any difference is refused.",
		"An approval makes at most one product; a second product needs a new approval.",
		"The price must be at most the shop limit certificate_max_price_cents, which the manager sets within the operating parameters; with none set, no product can be created. Supply is 1 to 100, in code.",
		"Every listing and certificate carries a fixed notice: sample, testnet only, paid in testnet USDC, no monetary value, no rights. The manager can delist a product at any time; orders already placed are honored.")
}

// Decision reads the DECISION line of a Director result; the same rule as office.Decision
// (internal/office checks that the two agree).
func Decision(result entry.Entry) string {
	out, _ := result["output"].(map[string]any)
	for _, line := range strings.Split(entry.Str(out["content"]), "\n") {
		line = strings.TrimSpace(strings.Trim(strings.TrimSpace(line), "*`"))
		if rest, ok := strings.CutPrefix(line, "DECISION:"); ok {
			return strings.ToLower(strings.TrimSpace(strings.Trim(rest, "*` .")))
		}
	}
	return ""
}

// Authorized returns the product proposal the Director authorized in the result at seq, or why
// that entry is not a usable authorization: it must be a successful Director result whose
// decision is "authorize", answering a request whose context holds a certificate proposal, and
// no product may have been created from it already.
func Authorized(all []entry.Entry, seq int) (map[string]any, error) {
	prop, err := Approved(all, seq)
	if err != nil {
		return nil, err
	}
	if id := MadeFrom(all, seq); id != "" {
		return nil, fmt.Errorf("product %s was already created from the authorization at seq %d", id, seq)
	}
	return prop, nil
}

// MadeFrom is the id of the product already created from the authorization at seq, or "".
func MadeFrom(all []entry.Entry, seq int) string {
	for _, p := range Products(all) {
		if p.AuthorizationSeq == int64(seq) {
			return p.ID
		}
	}
	return ""
}

// Approved is Authorized without the last condition: the proposal is returned even if a product was
// already created from it.
func Approved(all []entry.Entry, seq int) (map[string]any, error) {
	if seq < 0 || seq >= len(all) {
		return nil, fmt.Errorf("authorization_seq %d is not in the log", seq)
	}
	res := all[seq]
	if res["kind"] != "result" || res["role"] != "director" || res["operation"] != "decide" {
		return nil, fmt.Errorf("seq %d is not a Director decision", seq)
	}
	if res["outcome"] != "success" {
		return nil, fmt.Errorf("the Director call at seq %d did not succeed", seq)
	}
	if d := Decision(res); d != "authorize" {
		return nil, fmt.Errorf("the Director's decision at seq %d is %q, not \"authorize\"", seq, d)
	}
	ref, _ := res["refers_to"].(map[string]any)
	is, ok := entry.Int(ref["seq"])
	if !ok || is < 0 || is >= len(all) {
		return nil, fmt.Errorf("seq %d does not complete a request", seq)
	}
	in, _ := all[is]["input"].(map[string]any)
	req, _ := in["request"].(map[string]any)
	ctx, _ := req["context"].(map[string]any)
	prop, _ := ctx[ProposalKey].(map[string]any)
	if prop == nil || prop["kind"] != "certificate" {
		return nil, fmt.Errorf("the request at seq %d holds no certificate product proposal", is)
	}
	return prop, nil
}

// CheckProposal reports what is wrong with a proposal's terms; nil means none. maxPrice is the
// shop limit certificate_max_price_cents in cents, or -1 when none is set (then the price is
// reported as unsellable).
func CheckProposal(p map[string]any, maxPrice int64) []string {
	var problems []string
	if t := strings.TrimSpace(entry.Str(p["title"])); t == "" || len([]rune(t)) > 100 {
		problems = append(problems, "title must be 1 to 100 characters")
	}
	if d := entry.Str(p["description"]); len([]rune(d)) > 1000 {
		problems = append(problems, "description must be at most 1000 characters")
	}
	switch n, ok := int64Of(p["price_cents"]); {
	case !ok || n < 1:
		problems = append(problems, "price_cents must be a positive whole number")
	case maxPrice < 0:
		problems = append(problems, "no certificate price limit is set (certificate_max_price_cents), so no product can be sold")
	case n > maxPrice:
		problems = append(problems, fmt.Sprintf("price_cents %d is above the certificate price limit of %d", n, maxPrice))
	}
	if n, ok := int64Of(p["max_supply"]); !ok || n < 1 || n > MaxSupply {
		problems = append(problems, fmt.Sprintf("max_supply must be a whole number from 1 to %d", MaxSupply))
	}
	return problems
}

// BaseUnits is a price in cents as USDC base units (6 decimals).
func BaseUnits(cents int64) *big.Int {
	return new(big.Int).Mul(big.NewInt(cents), big.NewInt(centsToBaseUnit))
}

// FormatUSDC renders base units as a decimal amount, like "1.50".
func FormatUSDC(units *big.Int) string {
	s := units.Text(10)
	for len(s) <= USDCDecimals {
		s = "0" + s
	}
	whole, frac := s[:len(s)-USDCDecimals], strings.TrimRight(s[len(s)-USDCDecimals:], "0")
	for len(frac) < 2 {
		frac += "0"
	}
	return whole + "." + frac
}

// Delisted returns the ids of products the manager has delisted. A delisted product takes no new
// orders; orders already placed are still honored.
func Delisted(all []entry.Entry) map[string]bool {
	out := map[string]bool{}
	for _, e := range all {
		if e["kind"] != "result" || e["action"] != DelistAction || e["outcome"] != "success" {
			continue
		}
		o, _ := e["output"].(map[string]any)
		r, _ := o["result"].(map[string]any)
		if id := entry.Str(r["delisted"]); id != "" {
			out[id] = true
		}
	}
	return out
}
