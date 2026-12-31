package storefront

// Offline compatibility checks for #46. The old wallet proposal does not give
// this store permission to price a new product, collect USDC or print anything.
// Keep the entire rehearsal, including its synthetic limit, out of the app.

import (
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/approval"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/printify"
	"github.com/Coeternal-LLC/director-office/go/internal/printorder"
)

const legacyCostLimit = "wallet_max_cost_cents"

type printCost struct{ Item, Shipping, Tax int64 }

// Compare in cents without overflowing when the quote is out of range.
func (c printCost) within(limit int64) bool {
	return c.Item > 0 && c.Item <= limit && c.Shipping >= 0 && c.Shipping <= limit-c.Item &&
		c.Tax >= 0 && c.Tax <= limit-c.Item-c.Shipping
}

type printEstimate struct {
	Offer    Offer
	Item     printify.LineItem
	Cost     printCost
	Limit    int64
	LimitSeq int
}

// No provider client. Model one product response and a standard shipping
// option. A missing price differs from an explicit zero for shipping.
type quoteInputs struct {
	item               printify.LineItem
	enabled, available bool
	unit               int64
	standard           *int64
	taxPercent         int64
}

type walletReview struct {
	*intake
	core   Core
	buyer  OrderRequest
	log    []entry.Entry
	inputs quoteInputs
}

func newReview(t *testing.T) *walletReview {
	t.Helper()
	f := newIntake()
	variant, standard := int64(42), int64(500)
	f.offer.Kind, f.offer.Currency, f.offer.VariantID = Print, USD, &variant
	w := &walletReview{intake: f, core: workflow(t, f, nil), inputs: quoteInputs{
		item:    printify.LineItem{ProductID: "demo", VariantID: 42, Quantity: 1},
		enabled: true, available: true, unit: 1200, standard: &standard, taxPercent: 10,
	}}
	if !decode([]byte(order(customer)), &w.buyer) {
		t.Fatal("invalid synthetic buyer")
	}
	w.limit(2000)
	return w
}

// Exercise the same log reader as the other shop limits. No production
// setting or authorization is introduced for this historical limit name.
func (w *walletReview) limit(cents int64) {
	w.log = append(w.log, entry.Entry{"kind": "result", "action": "manager tool: " + approval.ShopLimitTool,
		"outcome": "success", "output": map[string]any{"result": map[string]any{"name": legacyCostLimit, "cents": cents}}})
}

func (w *walletReview) snapshot(t *testing.T) (printEstimate, error) {
	q := w.buyer
	o, err := w.core.Offer(t.Context(), q.SKU, q.OfferSHA256)
	n, seq, ok := approval.ShopLimit(w.log, legacyCostLimit)
	if err != nil || !ok || n <= 0 || n > 1<<53-1 || o.Kind != Print || o.Currency != USD || o.VariantID == nil ||
		!q.Agreed || !digest.MatchString(q.Token) || !q.Customer.validShape() || !q.Customer.validFor(Print) {
		return printEstimate{}, invalid
	}
	// Freeze the variant by value before a possible catalog change.
	id := *o.VariantID
	o.VariantID = &id
	o.Picture = nil
	return printEstimate{Offer: o, Item: printify.LineItem{ProductID: o.ProductID, VariantID: id, Quantity: 1}, Limit: n, LimitSeq: seq}, nil
}

// The retail price is the storefront's. Compare a separate cost estimate to
// the original maximum. The callback sees a synthetic US address without the
// email, status capability or any authority and cannot place an order.
func (w *walletReview) quote(t *testing.T, during func(printify.LineItem, printorder.Address)) (printEstimate, error) {
	before, err := w.snapshot(t)
	if err != nil {
		return printEstimate{}, invalid
	}
	if during != nil {
		a := *w.buyer.Customer.Address
		during(before.Item, printorder.Address{FirstName: a.FirstName, LastName: a.LastName, Country: a.Country,
			Region: a.Region, Address1: a.Address1, Address2: a.Address2, City: a.City, Zip: a.ZIP})
	}
	after, err := w.snapshot(t)
	x := w.inputs
	if err != nil || !reflect.DeepEqual(before, after) || x.item != before.Item || !x.enabled || !x.available ||
		x.standard == nil || x.taxPercent < 0 || x.taxPercent > 30 {
		return printEstimate{}, invalid
	}
	cost := printCost{Item: x.unit, Shipping: *x.standard}
	if !cost.within(before.Limit) {
		return printEstimate{}, invalid
	}
	// The historical 0–30 percent range and JSON-safe cents bound the product.
	cost.Tax = ((cost.Item+cost.Shipping)*x.taxPercent + 99) / 100
	if !cost.within(before.Limit) {
		return printEstimate{}, invalid
	}
	before.Cost = cost
	return before, nil
}

func TestWalletQuoteAndAdmissionBoundary(t *testing.T) {
	w := newReview(t)
	w.limit(1870)
	q, err := w.quote(t, func(line printify.LineItem, a printorder.Address) {
		if line != w.inputs.item || a.Country != "US" || a.Address1 != "1 Example Road" {
			t.Fatal("wrong delivery or product")
		}
	})
	if err != nil || q.Cost != (printCost{1200, 500, 170}) || q.Limit != 1870 || q.LimitSeq != 1 || q.Offer.PriceCents != 1250 {
		t.Fatal("retail price and cost ceiling must remain independent")
	}
	b, err := json.Marshal(q)
	if err != nil || strings.Contains(string(b), "Example Road") || strings.Contains(string(b), token) || strings.Contains(string(b), "buyer@") {
		t.Fatal("estimate leaked customer details")
	}
	if w.accepts != 0 || w.requests != 0 {
		t.Fatal("estimate had an effect")
	}

	// The existing public handler must still refuse wallet print admission.
	// A buyer cannot choose the price, variant, quantity or currency, either.
	c := workflow(t, w.intake, w.intake)
	for _, other := range []struct {
		kind     Kind
		currency Currency
		variant  *int64
	}{
		{Print, TestUSDC, w.offer.VariantID},
		{Print, Currency("USDC"), w.offer.VariantID},
		{Print, USD, nil},
		{Print, USD, new(int64)},
		{Certificate, TestUSDC, nil}, // shipping address in place of inscription
	} {
		w.offer.Kind, w.offer.Currency, w.offer.VariantID = other.kind, other.currency, other.variant
		if _, err := c.Place(t.Context(), w.buyer); err == nil {
			t.Fatal("alternate admission")
		}
		if run(t, c, "POST", store.CheckoutOrigin+"/orders", order(customer)).Code != 404 {
			t.Fatal("alternate HTTP admission")
		}
	}
	w.offer = q.Offer
	for _, extra := range []string{`"price_cents":1`, `"variant_id":43`, `"quantity":2`, `"currency":"TEST_USDC"`} {
		body := strings.TrimSuffix(order(customer), "}") + "," + extra + "}"
		if run(t, c, "POST", store.CheckoutOrigin+"/orders", body).Code != 404 {
			t.Fatal("buyer replaced terms")
		}
	}
	if w.accepts != 0 || w.requests != 0 {
		t.Fatal("changed terms reached authority")
	}
}

func TestWalletQuoteLimits(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*walletReview)
	}{
		{"missing variant", func(w *walletReview) { w.offer.VariantID = nil }},
		{"no assent", func(w *walletReview) { w.buyer.Agreed = false }},
		{"missing limit", func(w *walletReview) { w.log = nil }},
		{"tax pushes above limit", func(w *walletReview) { w.limit(1869) }},
		{"missing shipping", func(w *walletReview) { w.inputs.standard = nil }},
		{"wrong quantity", func(w *walletReview) { w.inputs.item.Quantity = 2 }},
		{"wrong product", func(w *walletReview) { w.inputs.item.ProductID = "other" }},
		{"wrong variant", func(w *walletReview) { w.inputs.item.VariantID++ }},
		{"disabled", func(w *walletReview) { w.inputs.enabled = false }},
		{"unavailable", func(w *walletReview) { w.inputs.available = false }},
		{"unknown item cost", func(w *walletReview) { w.inputs.unit = 0 }},
		{"negative shipping", func(w *walletReview) { *w.inputs.standard = -1 }},
		{"overflow", func(w *walletReview) { *w.inputs.standard = math.MaxInt64 }},
		{"tax too high", func(w *walletReview) { w.inputs.taxPercent = 31 }},
		{"withdrawn", func(w *walletReview) { w.closed = true }},
		{"sold out", func(w *walletReview) { w.sold = true }},
		{"outside US", func(w *walletReview) { w.buyer.Customer.Address.Country = "CA" }},
		{"stale listing", func(w *walletReview) { w.offer.OfferSHA256 = token }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newReview(t)
			tc.change(w)
			if _, err := w.quote(t, nil); err == nil || w.accepts != 0 {
				t.Fatal("unsafe estimate")
			}
		})
	}
	w := newReview(t)
	w.inputs.unit = 1201
	*w.inputs.standard = 0
	if q, err := w.quote(t, nil); err != nil || q.Cost.Tax != 121 {
		t.Fatal("free shipping or tax rounding")
	}
}

func TestWalletQuoteRechecksCatalog(t *testing.T) {
	for _, change := range []func(*walletReview){
		func(w *walletReview) { w.closed = true },
		func(w *walletReview) { w.sold = true },
		func(w *walletReview) { w.offer.PriceCents++ },
		func(w *walletReview) { (*w.offer.VariantID)++ },
		func(w *walletReview) { w.offer.ProductID = "other" },
		func(w *walletReview) { w.offer.MaxSupply++ },
		func(w *walletReview) { w.limit(2500) },
	} {
		w := newReview(t)
		if _, err := w.quote(t, func(printify.LineItem, printorder.Address) { change(w) }); err == nil {
			t.Fatal("changed while pricing")
		}
	}
}
