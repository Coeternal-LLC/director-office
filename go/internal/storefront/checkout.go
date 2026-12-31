package storefront

import (
	"context"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Coeternal-LLC/director-office/go/internal/shop"
)

// Order is the verified projection of a signed, durable order. Fulfilled is
// set by the authority only after it records the corresponding evidence.
type Order struct {
	Receipt      Receipt
	Signature    string
	Invoice      *Invoice
	Fulfilled    bool
	Cancellation string
	Expired      bool
}

// Authority is bound to a single approved store. Lookup must verify the
// status capability and, for a retry, the entire original request. Accept
// rechecks the offer, grant, customer and stock under its writer lock,
// commits the private order and returns created=true only for a new record.
type Authority interface {
	Catalog(context.Context) (Catalog, error)
	Lookup(ctx context.Context, token string, retry *OrderRequest) (*Order, error)
	Accept(ctx context.Context, q OrderRequest) (order Order, created bool, err error)
}

// TestIssuer is optional. It rechecks the disclosure grant under the writer
// lock, submits the previously recorded inscription once, validates the reply
// through check and persists the approved invoice. Never resubmit a lost reply.
type TestIssuer interface {
	RequestTestInvoice(ctx context.Context, orderID string, check func(map[string]any) (Invoice, error)) (Invoice, error)
}

// TestShop contains only the public read methods of the Office test shop.
// The status query always uses an empty upstream token.
type TestShop interface {
	Products() []any
	Order(id, token string) (map[string]any, error)
}

type checkoutFlow struct {
	authority Authority
	test      TestShop
	issuer    TestIssuer
}

// NewCheckout adds catalog selection, intake and invoice presentation to
// the HTTP adapter. No certificate shop is necessary for USD intake.
func NewCheckout(store Store, authority Authority, test TestShop) (Core, error) {
	issuer, _ := authority.(TestIssuer)
	if !validStore(store) || authority == nil || (test != nil && (store.OfficeOrigin == "" || issuer == nil)) {
		return nil, invalid
	}
	return &checkoutFlow{authority: authority, test: test, issuer: issuer}, nil
}

func (c *checkoutFlow) Catalog(ctx context.Context) (Catalog, error) {
	return c.authority.Catalog(ctx)
}

func (c *checkoutFlow) Offer(ctx context.Context, sku, revision string) (Offer, error) {
	catalog, err := c.Catalog(ctx)
	if err != nil || !catalog.Open {
		return Offer{}, invalid
	}
	var o Offer
	for _, listing := range catalog.Listings {
		if listing.SKU != sku {
			continue
		}
		if !listing.Available || listing.OfferSHA256 != revision || o.SKU != "" {
			return Offer{}, invalid
		}
		o = listing.Offer
	}
	if !slug.MatchString(o.SKU) || !digest.MatchString(o.OfferSHA256) || !slug.MatchString(o.ProductID) ||
		o.MaxSupply == 0 || o.PriceCents == 0 || !validItem(o.Kind, o.VariantID, o.Currency) ||
		o.Terms == "" || o.Title == "" || (o.Currency == TestUSDC && c.test == nil) {
		return Offer{}, invalid
	}
	return o, nil
}

func (c *checkoutFlow) Status(ctx context.Context, token string) (Result, error) {
	if !digest.MatchString(token) {
		return Result{}, invalid
	}
	o, err := c.authority.Lookup(ctx, token, nil)
	if err != nil || o == nil {
		return Result{}, invalid
	}
	return c.status(*o)
}

func (c *checkoutFlow) Place(ctx context.Context, q OrderRequest) (Result, error) {
	if !slug.MatchString(q.SKU) || !digest.MatchString(q.OfferSHA256) || !digest.MatchString(q.Token) || !q.Agreed || !q.Customer.validShape() {
		return Result{}, invalid
	}
	existing, err := c.authority.Lookup(ctx, q.Token, &q)
	if err != nil {
		return Result{}, invalid
	}
	if existing != nil {
		return c.status(*existing)
	}
	o, err := c.Offer(ctx, q.SKU, q.OfferSHA256)
	if err != nil || !q.Customer.validFor(o.Kind) {
		// A concurrent identical request can consume the last unit between
		// Lookup and Offer. Only return an exact, authenticated retry.
		if saved, e := c.authority.Lookup(ctx, q.Token, &q); e == nil && saved != nil {
			return c.status(*saved)
		}
		return Result{}, invalid
	}
	var expected sequence
	if o.Currency == TestUSDC {
		expected, err = preflight(c.test.Products(), o)
		if err != nil {
			return Result{}, invalid
		}
	}
	order, created, err := c.authority.Accept(ctx, q)
	if err != nil || !matches(order, o) {
		return Result{}, invalid
	}
	if !created || o.Currency == USD {
		return c.status(order)
	}
	// The core has durably accepted the order. If disclosure, a remote
	// response, or persistence is uncertain, show reconciliation guidance.
	if order.Invoice != nil || order.Fulfilled {
		return Result{}, invalid
	}
	var checked *Invoice
	reply, err := c.issuer.RequestTestInvoice(ctx, order.Receipt.OrderID, func(v map[string]any) (Invoice, error) {
		i, status, err := parseInvoice(v, order.Receipt)
		if err != nil || status != "awaiting payment" || i.ProductSeq != expected.product ||
			i.AuthorizationSeq != expected.authorization {
			return Invoice{}, invalid
		}
		checked = &i
		return i, nil
	})
	if err != nil || checked == nil || reply != *checked {
		return c.status(order)
	}
	return payable(Result{Receipt: order.Receipt, Signature: order.Signature}, reply), nil
}

// Guard against a crossed projection before returning anything to a buyer.
// The core is responsible for signature, scope, and capability verification.
func validItem(kind Kind, variant *int64, currency Currency) bool {
	switch kind {
	case Certificate:
		return variant == nil && (currency == USD || currency == TestUSDC)
	case Print:
		return currency == USD && variant != nil && *variant > 0 && *variant <= 1<<53-1
	}
	return false
}

var orderID = regexp.MustCompile(`^[a-f0-9]{32}$`)

func validProjection(o Order) bool {
	r := o.Receipt
	return o.Signature != "" && r.Seller == "Spirit" && r.Schema == "coeternal.storefront.receipt/v1" &&
		digest.MatchString(r.Scope) && orderID.MatchString(r.OrderID) && digest.MatchString(r.CustomerCommitment) &&
		digest.MatchString(r.OfferSHA256) && r.Quantity == 1 && r.PriceCents > 0 && slug.MatchString(r.ProductID) &&
		validItem(r.Kind, r.VariantID, r.Currency)
}

func matches(order Order, o Offer) bool {
	r := order.Receipt
	return validProjection(order) && r.OfferSHA256 == o.OfferSHA256 &&
		r.ProductID == o.ProductID && r.Kind == o.Kind && r.Title == o.Title && r.Terms == o.Terms &&
		r.PriceCents == o.PriceCents && r.Currency == o.Currency && r.PaymentUntil == o.PaymentUntil &&
		(r.VariantID == nil && o.VariantID == nil || r.VariantID != nil && o.VariantID != nil && *r.VariantID == *o.VariantID)
}

var zipCode = regexp.MustCompile(`^[0-9]{5}(-[0-9]{4})?$`)

const usRegions = " AL AK AZ AR CA CO CT DE DC FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY AS GU MP PR VI AA AE AP "

func oneLine(s string, max int) bool {
	return utf8.ValidString(s) && strings.TrimSpace(s) != "" && utf8.RuneCountInString(s) <= max &&
		strings.IndexFunc(s, func(r rune) bool {
			return unicode.IsControl(r) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069)
		}) < 0
}

func (c Customer) validFor(kind Kind) bool {
	if kind == Certificate && c.Inscription != nil {
		v := *c.Inscription
		return utf8.ValidString(v) && strings.TrimSpace(v) != "" && utf8.RuneCountInString(v) <= shop.MaxInscription &&
			strings.IndexFunc(v, func(r rune) bool { return r != '\n' && unicode.IsControl(r) }) < 0
	}
	if kind != Print || c.Address == nil || c.Email == nil {
		return false
	}
	a := c.Address
	for _, line := range []string{a.FirstName, a.LastName, a.Address1, a.City} {
		if !oneLine(line, 100) {
			return false
		}
	}
	user, domain, ok := strings.Cut(*c.Email, "@")
	return ok && oneLine(*c.Email, 254) && strings.IndexFunc(*c.Email, unicode.IsSpace) < 0 && user != "" &&
		!strings.Contains(domain, "@") && strings.Contains(domain, ".") && !strings.Contains(domain, "..") &&
		!strings.HasPrefix(domain, ".") && !strings.HasSuffix(domain, ".") &&
		(a.Address2 == "" || oneLine(a.Address2, 100)) && a.Country == "US" && len(a.Region) == 2 &&
		strings.Contains(usRegions, " "+a.Region+" ") && zipCode.MatchString(a.ZIP)
}
