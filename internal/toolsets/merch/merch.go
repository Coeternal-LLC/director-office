// Package merch gives the manager print-on-demand drafts through StableMerch: the catalog, an
// unpaid product and preview from one of the company's own designs, and an unpaid order. The
// paid step (commit) is not offered, so nothing here can spend money.
//
// The office signs in to StableMerch with an account it derives in the TEE (dstack domain
// coeternal/company/merch-identity/v1). The account holds no money; the startup attestation names
// it, so drafts StableMerch ties to that address are provably the office's.
//
// Settings: MERCH_STABLEMERCH=on turns it on; STABLEMERCH_BASE_URL (default
// https://stablemerch.dev); MERCH_TEST_SHIP_TO, a JSON address for test orders. Ship-to addresses
// never pass through the manager: it names "test" and the toolset reads the address itself, and
// the address is withheld from the log.
package merch

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Coeternal-LLC/director-office/internal/designs"
	"github.com/Coeternal-LLC/director-office/internal/eth"
	"github.com/Coeternal-LLC/director-office/internal/stablemerch"
	"github.com/Coeternal-LLC/director-office/internal/tools"
)

func init() { tools.Register("merch", New) }

// IdentityDomain is the dstack key domain of the sign-in account.
const IdentityDomain = "coeternal/company/merch-identity/v1"

// Designs are the company's own artwork (internal/designs): the only images it will print.
func Designs() []string { return designs.Names() }

func designDataURL(name string) (string, error) { return designs.DataURL(name) }

type Merch struct {
	base     string
	testShip *stablemerch.Destination
	client   *stablemerch.Client
	identity *eth.Account
}

func New(env tools.Env) (tools.Toolset, string, error) {
	if env("MERCH_STABLEMERCH") != "on" {
		return nil, "MERCH_STABLEMERCH is not on", nil
	}
	m := &Merch{base: env("STABLEMERCH_BASE_URL")}
	if m.base == "" {
		m.base = stablemerch.Base
	}
	if v := env("MERCH_TEST_SHIP_TO"); v == "" && env("TEST_SHIP_TO") != "" {
		// The shared test address is in Printful's fields; StableMerch names them differently.
		var r struct{ Name, Address1, Address2, City, StateCode, Zip, CountryCode, Phone string }
		var raw map[string]string
		if err := json.Unmarshal([]byte(env("TEST_SHIP_TO")), &raw); err != nil {
			return nil, "", fmt.Errorf("TEST_SHIP_TO: not a JSON recipient: %v", err)
		}
		r.Name, r.Address1, r.Address2, r.City = raw["name"], raw["address1"], raw["address2"], raw["city"]
		r.StateCode, r.Zip, r.CountryCode, r.Phone = raw["state_code"], raw["zip"], raw["country_code"], raw["phone"]
		m.testShip = &stablemerch.Destination{FullName: r.Name, StreetAddress: r.Address1, ExtendedAddress: r.Address2,
			Locality: r.City, Region: r.StateCode, PostalCode: r.Zip, Country: r.CountryCode, Phone: r.Phone}
	} else if v != "" {
		var d stablemerch.Destination
		if err := json.Unmarshal([]byte(v), &d); err != nil {
			return nil, "", fmt.Errorf("MERCH_TEST_SHIP_TO: not a JSON address: %v", err)
		}
		if d.FullName == "" || d.StreetAddress == "" || d.Locality == "" || d.PostalCode == "" || d.Country == "" {
			return nil, "", fmt.Errorf("MERCH_TEST_SHIP_TO needs full_name, street_address, address_locality, postal_code and address_country")
		}
		m.testShip = &d
	}
	return m, "", nil
}

// UseKeys derives the sign-in account in the TEE.
func (m *Merch) UseKeys(key tools.KeyFunc) error {
	k, err := key(IdentityDomain, "secp256k1")
	if err != nil {
		return err
	}
	if m.identity, err = eth.NewAccount(k); err != nil {
		return err
	}
	m.client, err = stablemerch.New(m.base, m.identity)
	return err
}

func (m *Merch) Accounts() []map[string]any {
	if m.identity == nil {
		return nil
	}
	return []map[string]any{{"purpose": "print-on-demand sign-in (StableMerch); holds no money",
		"address": m.identity.Hex(), "public_key": m.identity.PublicKey(), "key_domain": IdentityDomain}}
}

func (m *Merch) Name() string   { return "merch" }
func (m *Merch) System() string { return "StableMerch" }
func (m *Merch) Host() string {
	if m.client == nil {
		return "stablemerch.dev"
	}
	return m.client.Host()
}

func (m *Merch) Notes() string {
	n := "Print-on-demand through StableMerch, in drafts only: you can see the catalog, make an unpaid product " +
		"and preview from one of the company's own designs, prepare an unpaid order, and cancel a draft. " +
		"Paying for an order is not available to you. Print only the designs listed in merch_create_draft. " +
		"Drafts take a while to build: check one with merch_get_draft until it is preview_ready before preparing an order."
	if m.testShip == nil {
		n += " No test ship-to address is set, so merch_prepare_order will refuse."
	}
	return n
}

func (m *Merch) Specs() []tools.Spec {
	return []tools.Spec{
		{Name: "merch_catalog", Operation: "read", Description: "Products StableMerch prints (shirts, heavyweight shirts, mugs), with sizes, colors and prices."},
		{Name: "merch_create_draft", Operation: "create",
			Description: "Make an unpaid product and preview from a company design. Free; nothing is printed or charged.",
			Params: map[string]any{
				"product_slug": tools.String("shirt, heavyweight-shirt or mug"),
				"design":       tools.String(fmt.Sprintf("one of the company's designs: %s", strings.Join(Designs(), ", "))),
				"size":         tools.String("S, M, L, XL, 2XL, 3XL, 4XL, 5XL or 7XL; shirts only"),
				"color":        tools.String("a color the catalog lists for the product"),
				"placement":    tools.String("front or back"),
			}, Required: []string{"product_slug", "design"}},
		{Name: "merch_get_draft", Operation: "read", Description: "One draft: its status, preview images, price and order.",
			Params: map[string]any{"draft_id": tools.String("Draft id")}, Required: []string{"draft_id"}},
		{Name: "merch_list_drafts", Operation: "read", Description: "The company's drafts, newest first.",
			Params: map[string]any{"page": tools.Integer("Page, from 1")}},
		{Name: "merch_prepare_order", Operation: "create",
			Description: "Prepare the draft's order, unpaid, shipping to the test address. Nothing is charged or printed.",
			Params: map[string]any{"draft_id": tools.String("Draft id"),
				"ship_to": tools.String(`"test": the test address in the office's settings (the only choice for now)`)},
			Required: []string{"draft_id", "ship_to"}},
		{Name: "merch_retry_draft", Operation: "update", Description: "Retry a draft whose status is failed_retryable.",
			Params: map[string]any{"draft_id": tools.String("Draft id")}, Required: []string{"draft_id"}},
		{Name: "merch_cancel_draft", Operation: "cancel", Description: "Cancel an unpaid draft.",
			Params: map[string]any{"draft_id": tools.String("Draft id")}, Required: []string{"draft_id"}},
	}
}

// withholdShipTo marks every address in StableMerch's answer private: what it echoes back of the
// destination and buyer.
func withholdShipTo(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, val := range x {
			switch k {
			case "destinations", "destination", "buyer", "address", "shipping_address", "address_to", "recipient":
				out[k] = tools.Private{Value: val}
			default:
				out[k] = withholdShipTo(val)
			}
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = withholdShipTo(val)
		}
		return out
	case string:
		if strings.HasPrefix(x, "data:") && len(x) > 200 {
			return fmt.Sprintf("[inline data, %d characters]", len(x))
		}
	}
	return v
}

func (m *Merch) Run(c tools.Call) (tools.Result, error) {
	if m.client == nil {
		return tools.Result{}, fmt.Errorf("merch has no sign-in account")
	}
	a := c.Args
	var out any
	var err error
	switch c.Name {
	case "merch_catalog":
		out, err = m.client.Catalog()
	case "merch_create_draft":
		img, derr := designDataURL(tools.Str(a, "design"))
		if derr != nil {
			return tools.Result{}, derr
		}
		id := "coeternal-" + c.IdempotencyKey
		if len(id) > 128 {
			id = id[:128]
		}
		out, err = m.client.CreateDraft(stablemerch.DraftRequest{ClientRequestID: id,
			ProductSlug: tools.Str(a, "product_slug"), ImageURL: img, Size: tools.Str(a, "size"),
			Color: tools.Str(a, "color"), Placement: tools.Str(a, "placement"), Quantity: 1})
	case "merch_get_draft":
		out, err = m.client.Draft(tools.Str(a, "draft_id"))
	case "merch_list_drafts":
		p, _ := tools.Int(a, "page")
		out, err = m.client.Drafts(int(p))
	case "merch_prepare_order":
		if tools.Str(a, "ship_to") != "test" {
			return tools.Result{}, fmt.Errorf(`ship_to must be "test": real customer orders are not wired up yet`)
		}
		if m.testShip == nil {
			return tools.Result{}, fmt.Errorf("no test address is set (MERCH_TEST_SHIP_TO)")
		}
		out, err = m.client.PrepareOrder(tools.Str(a, "draft_id"), *m.testShip)
		if e, ok := err.(*stablemerch.Error); ok {
			// The body can echo the address back (ADDRESS_CORRECTION_REQUIRED): keep only the code.
			err = fmt.Errorf("stablemerch %d %s: the order was not prepared", e.Status, e.Code)
		}
	case "merch_retry_draft":
		out, err = m.client.Retry(tools.Str(a, "draft_id"))
	case "merch_cancel_draft":
		out, err = m.client.Cancel(tools.Str(a, "draft_id"))
	default:
		return tools.Result{}, fmt.Errorf("no such tool %q", c.Name)
	}
	if err != nil {
		return tools.Result{}, err
	}
	return tools.Result{Output: withholdShipTo(out)}, nil
}
