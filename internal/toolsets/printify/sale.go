package printify

import (
	"fmt"
	"github.com/Coeternal-LLC/director-office/internal/entry"
	api "github.com/Coeternal-LLC/director-office/internal/printify"
	"github.com/Coeternal-LLC/director-office/internal/shop"
	"net/mail"
	"strings"
)

func (p *Printify) SaleReady() bool {
	return p.walletSale && p.manualOK
}

func (p *Printify) FixedRecipient() bool { return p.ship != nil && p.ship.Email != "" }
func (p *Printify) Recipient(input api.Address) (api.Address, error) {
	if p.FixedRecipient() {
		return *p.ship, nil
	}
	for _, field := range []string{input.FirstName, input.LastName, input.Email, input.Address1, input.City, input.Country, input.Zip} {
		if strings.TrimSpace(field) == "" || len(field) > 150 {
			return api.Address{}, fmt.Errorf("complete the test recipient fields")
		}
	}
	if len(input.Country) != 2 || (input.Country == "US" && len(input.Region) != 2) {
		return api.Address{}, fmt.Errorf("use two-letter country and US state codes")
	}
	if a, err := mail.ParseAddress(input.Email); err != nil || a.Address != input.Email {
		return api.Address{}, fmt.Errorf("enter a valid recipient email")
	}
	return input, nil
}
func (p *Printify) QuoteSale(prod shop.Product, recipient api.Address) error {
	if !p.SaleReady() {
		return fmt.Errorf("staging test recipient or manual shop is unavailable")
	}
	raw, err := p.client.Product(prod.VendorID)
	if err != nil {
		return fmt.Errorf("Printify product lookup failed")
	}
	vs, _ := raw["variants"].([]any)
	for _, item := range vs {
		v, _ := item.(map[string]any)
		id, _ := entry.Int(v["id"])
		if int64(id) != prod.Variant || v["is_enabled"] != true || v["is_available"] == false {
			continue
		}
		cost, ok := entry.Int(v["cost"])
		if !ok || cost < 1 {
			return fmt.Errorf("Printify did not quote a unit cost")
		}
		quote, err := p.client.ShippingCost(recipient, saleLine(prod))
		if err != nil {
			return fmt.Errorf("Printify shipping quote failed")
		}
		ship, ok := entry.Int(quote["standard"])
		if !ok || cost+ship > MaxCents {
			return fmt.Errorf("standard delivery unavailable within staging ceiling")
		}
		return nil
	}
	return fmt.Errorf("authorized Printify variant unavailable")
}

func saleLine(prod shop.Product) []api.LineItem {
	return []api.LineItem{{ProductID: prod.VendorID, VariantID: prod.Variant, Quantity: 1}}
}

// Only the payment watcher calls this method. Printify enforces uniqueness of external_id.
func (p *Printify) EnsureHeld(order string, prod shop.Product, recipient api.Address) (string, error) {
	if !p.SaleReady() {
		return "", fmt.Errorf("held-order staging unavailable")
	}
	ext := "coeternal-" + order
	o, err := p.client.OrderByExternalID(ext)
	if err != nil {
		return "", fmt.Errorf("Printify order reconciliation unavailable")
	}
	if o == nil {
		if err = p.QuoteSale(prod, recipient); err != nil {
			return "", err
		}
		created, err := p.client.CreateOrder(ext, "Coeternal staging", recipient, saleLine(prod))
		if err != nil {
			return "", fmt.Errorf("Printify submission unconfirmed; reconciliation pending")
		}
		id := entry.Str(created["id"])
		o, err = p.client.Order(id)
		if err != nil {
			return "", fmt.Errorf("Printify status lookup pending")
		}
	}
	id := entry.Str(o["id"])
	held, err := parseHeldOrder(o, id)
	if err != nil || id == "" || held.status != "on-hold" || held.product != prod.VendorID || int64(held.variant) != prod.Variant || held.quantity != 1 {
		return "", fmt.Errorf("Printify has not confirmed the expected held item")
	}
	return id, nil
}
