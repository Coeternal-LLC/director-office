// Package storefront presents an approved public catalog and an isolated
// checkout. It owns neither the order journal nor the decision to accept.
package storefront

import "context"

// Store contains only the public fields of a core-validated Spirit store.
// Bind a Core to that same store. Do not select one from customer input.
type Store struct {
	Name           string
	PublicOrigin   string
	CheckoutOrigin string
	OfficeOrigin   string // disclosed for a test certificate
}

type Kind string
type Currency string

const (
	Certificate Kind     = "certificate"
	Print       Kind     = "print"
	USD         Currency = "USD"
	TestUSDC    Currency = "TEST_USDC"
)

// Offer contains authorized display fields. Terms is the complete text
// from the core, including its settlement and test-network notices.
type Offer struct {
	SKU, OfferSHA256   string
	ProductID          string
	VariantID          *int64
	MaxSupply          uint32
	Title, Description string
	Kind               Kind
	PriceCents         uint32
	PaymentUntil       int64
	Currency           Currency
	Terms              string
	Picture            []byte // approved PNG or JPEG
}

type Listing struct {
	Offer
	Available bool
}

type Catalog struct {
	Copy     string
	Open     bool // current grant and intake open, as checked by the core
	Listings []Listing
}

// Core must recheck authority, offer revision, availability and customer
// details when placing an order. It owns locking, retries, private storage,
// signatures, optional test checkout and reconciliation. Status is independent
// of whether the store is accepting new orders. Calls can be concurrent.
type Core interface {
	Catalog(context.Context) (Catalog, error)
	Offer(ctx context.Context, sku, offerSHA256 string) (Offer, error)
	Place(context.Context, OrderRequest) (Result, error)
	Status(ctx context.Context, token string) (Result, error)
}

// OrderRequest contains private information. Never log it or include it in
// a URL. Token is the customer's status and retry capability.
type OrderRequest struct {
	SKU         string   `json:"sku"`
	OfferSHA256 string   `json:"offer_sha256"`
	Token       string   `json:"token"`
	Agreed      bool     `json:"agreed"`
	Customer    Customer `json:"customer"`
}

type Customer struct {
	Inscription *string  `json:"inscription,omitempty"`
	Email       *string  `json:"email,omitempty"`
	Address     *Address `json:"address_to,omitempty"`
}

type Address struct {
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
	Country   string `json:"country"`
	Region    string `json:"region"`
	Address1  string `json:"address1"`
	Address2  string `json:"address2"`
	City      string `json:"city"`
	ZIP       string `json:"zip"`
}

// Result mirrors the public projection returned by the order core. Do not
// forward a provider response or a journal entry to the browser.
type Result struct {
	Status    string   `json:"status"`
	Receipt   Receipt  `json:"receipt"`
	Signature string   `json:"signature"`
	Invoice   *Invoice `json:"invoice"`
}

type Receipt struct {
	Schema             string   `json:"schema"`
	Scope              string   `json:"scope"`
	OrderID            string   `json:"order_id"`
	Seller             string   `json:"seller"`
	Kind               Kind     `json:"kind"`
	ProductID          string   `json:"product_id"`
	VariantID          *int64   `json:"variant_id"`
	Quantity           uint32   `json:"quantity"`
	PriceCents         uint32   `json:"price_cents"`
	Currency           Currency `json:"currency"`
	Title              string   `json:"title"`
	Terms              string   `json:"terms"`
	OfferSHA256        string   `json:"offer_sha256"`
	AcceptedAt         int64    `json:"accepted_at"`
	PaymentUntil       int64    `json:"payment_until,omitempty"`
	CustomerCommitment string   `json:"customer_commitment"`
}

type Invoice struct {
	OrderID          string  `json:"order_id"`
	OrderSeq         uint64  `json:"order_seq"`
	ProductSeq       uint64  `json:"product_seq"`
	AuthorizationSeq uint64  `json:"authorization_seq"`
	Pay              Payment `json:"pay"`
	ExpiresAt        string  `json:"expires_at"`
}

type Payment struct {
	ChainID         uint64 `json:"chain_id"`
	Token           string `json:"token"`
	To              string `json:"to"`
	AmountBaseUnits string `json:"amount_base_units"`
	Amount          string `json:"amount"`
}
