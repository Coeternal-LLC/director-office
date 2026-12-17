package shop

// The wallet store: printed products sold for test USDC beside the certificates. Everything here
// is read from the company log, as for certificates: what is listed, whether the store is open,
// and how far each printed order has come. The office (go/internal/office/walletprint.go) sells; the
// storefront toolset (go/internal/toolsets/storefront) lets the manager list products and settle
// orders that went wrong.

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/Coeternal-LLC/director-office/go/internal/approval"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
)

const (
	// PrintKind is the product kind of a printed product, in listings and order entries.
	PrintKind = "print"
	// PrintIDPrefix starts every printed product's id.
	PrintIDPrefix = "print-"
	// PaymentAction is the log action of a payment the office submits for a buyer.
	PaymentAction = "shop payment"
	// PrintAction is the log action of a printed order's Printify order.
	PrintAction = "shop print order"
	// The manager's tools, as log actions.
	ListAction    = "manager tool: list_print_product"
	UnlistAction  = "manager tool: unlist_print_product"
	ResolveAction = "manager tool: resolve_store_order"
	draftAction   = "manager tool: printify_create_product"

	// StoreKind is the kind of Director proposal that closes or reopens the store.
	StoreKind = "wallet_store"
	// PrintProposalKind is the kind of Director proposal that approves a printed product; the same
	// as the printify toolset's ProposalKind.
	PrintProposalKind = "printify_product"

	// PrintNotice is shown with every printed product while the store runs on testnet.
	PrintNotice = "Test store: paid for with test USDC on Base Sepolia, which has no monetary value. " +
		"A paid order is placed with our printer, Printify, and stays on hold there: nothing is printed or shipped."
)

func init() {
	approval.RegisterKind(StoreKind,
		`Only a Director decision whose DECISION line is exactly "authorize" changes the wallet store; any other answer changes nothing.`,
		"proposal.open is true or false: false stops new orders for printed products, true reopens the store. The latest authorized decision is in force; with none, the store is open. An open value that is neither closes it.",
		"Orders already placed are still honored, and certificates are not affected.")
	approval.RegisterKind(PrintProposalKind,
		"While the wallet store is on, the manager may list an approved product there (list_print_product, if the operating parameters permit it) at the approved price, for test USDC. No further Director approval is asked for.")
}

// Listing is one printed product in the store: one variant of a product the Director approved and
// the manager made with Printify.
type Listing struct {
	Product
	VendorID  string // Printify's product id
	Variant   int64
	Mockup    string // picture, on Printify's image host; "" when there is none
	Listed    bool
	ListedSeq int64 // the manager's latest list or unlist call
}

// Map is the listing as buyers see it.
func (l Listing) Map() map[string]any {
	m := map[string]any{"id": l.ID, "kind": PrintKind, "title": l.Title, "description": l.Description,
		"price_cents": l.PriceCents, "max_supply": l.MaxSupply, "authorization_seq": l.AuthorizationSeq, "notice": PrintNotice}
	if l.Mockup != "" {
		m["mockup"] = l.Mockup
	}
	return m
}

// Draft reads one variant of the printed product made at seq (a printify_create_product result)
// as a listing. Title and price are the ones the Director approved.
func Draft(all []entry.Entry, seq int, variant int64) (Listing, error) {
	if seq < 0 || seq >= len(all) {
		return Listing{}, fmt.Errorf("product_seq %d is not in the log", seq)
	}
	e := all[seq]
	if e["kind"] != "result" || e["action"] != draftAction || e["outcome"] != "success" {
		return Listing{}, fmt.Errorf("seq %d is not a product printify_create_product made", seq)
	}
	out, _ := e["output"].(map[string]any)
	res, _ := out["result"].(map[string]any)
	prod, _ := res["product"].(map[string]any)
	as, ok := entry.Int(res[approval.SeqArg])
	if !ok {
		return Listing{}, fmt.Errorf("the product at seq %d names no approval", seq)
	}
	g, err := approval.Find(all, as, PrintProposalKind)
	if err != nil {
		return Listing{}, err
	}
	l := Listing{VendorID: entry.Str(prod["id"]), Variant: variant, Mockup: mockup(prod)}
	l.ID = fmt.Sprintf("%s%d-%d", PrintIDPrefix, seq, variant)
	l.Title, l.Description = strings.TrimSpace(entry.Str(g.Proposal["title"])), entry.Str(g.Proposal["description"])
	l.ProductSeq, l.AuthorizationSeq = int64(seq), int64(as)
	if l.PriceCents, ok = int64Of(g.Proposal["price_cents"]); !ok || l.PriceCents < 1 {
		return Listing{}, fmt.Errorf("the approval at seq %d has no usable price", as)
	}
	vs, _ := prod["variants"].([]any)
	for _, v := range vs {
		m, _ := v.(map[string]any)
		if id, ok := int64Of(m["id"]); ok && id == variant && l.VendorID != "" {
			if t := entry.Str(m["title"]); t != "" {
				l.Title += " (" + t + ")"
			}
			return l, nil
		}
	}
	return Listing{}, fmt.Errorf("the product at seq %d has no variant %d", seq, variant)
}

// mockup is the product's picture, from Printify's own image hosts only.
func mockup(prod map[string]any) string {
	best := ""
	imgs, _ := prod["mockups"].([]any)
	for _, im := range imgs {
		m, _ := im.(map[string]any)
		u, err := url.Parse(entry.Str(m["src"]))
		if err != nil || u.Scheme != "https" || u.User != nil ||
			(u.Host != "images-api.printify.com" && u.Host != "images.printify.com") {
			continue
		}
		if m["is_default"] == true {
			return u.String()
		}
		if best == "" {
			best = u.String()
		}
	}
	return best
}

// Listings are the printed products ever listed, in the order they first were. The latest list or
// unlist call for each is in force.
func Listings(all []entry.Entry) []Listing {
	var out []Listing
	at := map[string]int{}
	for _, e := range all {
		if e["kind"] != "result" || e["outcome"] != "success" || (e["action"] != ListAction && e["action"] != UnlistAction) {
			continue
		}
		o, _ := e["output"].(map[string]any)
		r, _ := o["result"].(map[string]any)
		id := entry.Str(r["listing_id"])
		seq, _ := int64Of(e["seq"])
		i, known := at[id]
		if e["action"] == UnlistAction {
			if known {
				out[i].Listed, out[i].ListedSeq = false, seq
			}
			continue
		}
		ps, variant, err := ParseListingID(id)
		if err != nil {
			continue
		}
		l, err := Draft(all, ps, variant)
		if err != nil {
			continue
		}
		l.MaxSupply, _ = int64Of(r["max_supply"])
		l.Listed, l.ListedSeq = true, seq
		if !known {
			i = len(out)
			at[id], out = i, append(out, Listing{})
		}
		out[i] = l
	}
	return out
}

// ParseListingID splits a listing id into its product's seq and its variant.
func ParseListingID(id string) (seq int, variant int64, err error) {
	rest, ok := strings.CutPrefix(id, PrintIDPrefix)
	a, b, ok2 := strings.Cut(rest, "-")
	seq, err1 := strconv.Atoi(a)
	variant, err2 := strconv.ParseInt(b, 10, 64)
	if !ok || !ok2 || err1 != nil || err2 != nil || fmt.Sprintf("%s%d-%d", PrintIDPrefix, seq, variant) != id {
		return 0, 0, fmt.Errorf("%q is not a printed product's id", id)
	}
	return seq, variant, nil
}

// StoreOpen says whether the store takes new orders for printed products, and the seq of the
// Director decision that says so (-1 when there is none: the store starts open).
func StoreOpen(all []entry.Entry) (open bool, seq int) {
	for i := len(all) - 1; i >= 0; i-- {
		if all[i]["role"] != "director" || all[i]["kind"] != "result" {
			continue
		}
		if g, err := approval.Find(all, i, StoreKind); err == nil {
			return g.Proposal["open"] == true, i
		}
	}
	return true, -1
}

// States of a printed order.
const (
	SaleUnpaid   = "awaiting payment"
	SaleExpired  = "expired"
	SalePaid     = "paid"
	SaleHeld     = "on hold"
	SaleNeeds    = "needs a person"
	SaleResolved = "resolved"
)

// NeedsRefund is what a paid order that could not be printed needs, as the log and the order say it.
const NeedsRefund = "a refund or a person: the buyer has paid and has no print order"

// OwedFrom is the least money, in base units, that is owed back: one cent. Less can be sent to an
// order's public address by anyone, at no cost, just to make work; it only shows in the payment.
var OwedFrom = BaseUnits(1)

// Sale is one printed order as the log tells it.
type Sale struct {
	OrderID    string
	Seq        int // the order's intent
	ListingID  string
	VendorID   string // Printify's product id
	Variant    int64
	LimitCents int64 // the cost limit it was sold under
	State      string
	Needs      string // what a person must do: always set in SaleNeeds, and in any state when an overpayment is owed back
	owes       string // the overpayment, until it is resolved
	PaidSeq    int    // the result that recorded the payment; 0 when there is none
	PrintSeq   int    // the latest print order's intent; 0 when there is none
	PrintOpen  bool   // that intent has no result yet
	PrintifyID string
}

// Sales are the printed orders, in the order they were placed.
func Sales(all []entry.Entry) []*Sale {
	var out []*Sale
	byID, byOrder, byPrint := map[string]*Sale{}, map[int]*Sale{}, map[int]*Sale{}
	for _, e := range all {
		seq, _ := entry.Int(e["seq"])
		in, _ := e["input"].(map[string]any)
		res, _ := e["output"].(map[string]any)
		ref, _ := e["refers_to"].(map[string]any)
		rseq, _ := entry.Int(ref["seq"])
		needs := func(s *Sale, or string) {
			s.State, s.Needs = SaleNeeds, entry.Str(res["needs"])
			if s.Needs == "" {
				s.Needs = or
			}
		}
		switch {
		case e["action"] == OrderAction && e["kind"] == "intent":
			p, _ := in["product"].(map[string]any)
			if p["kind"] != PrintKind {
				continue
			}
			q, _ := in["quote"].(map[string]any)
			s := &Sale{OrderID: entry.Str(in["order_id"]), Seq: seq, ListingID: entry.Str(p["id"]),
				VendorID: entry.Str(p["printify_product_id"]), State: SaleUnpaid}
			s.Variant, _ = int64Of(p["variant_id"])
			s.LimitCents, _ = int64Of(q["limit_cents"])
			out = append(out, s)
			byID[s.OrderID], byOrder[seq] = s, s
		case e["action"] == OrderAction && e["kind"] == "result" && byOrder[rseq] != nil:
			s := byOrder[rseq]
			switch {
			case e["outcome"] == "success":
				s.State, s.PaidSeq, s.owes = SalePaid, seq, entry.Str(res["owes"])
			case res["needs"] != nil:
				needs(s, "")
			default:
				s.State = SaleExpired
			}
		case e["action"] == PrintAction && e["kind"] == "intent" && byID[entry.Str(in["order_id"])] != nil:
			s := byID[entry.Str(in["order_id"])]
			s.PrintSeq, s.PrintOpen = seq, true
			byPrint[seq] = s
		case e["action"] == PrintAction && e["kind"] == "result" && byPrint[rseq] != nil:
			s := byPrint[rseq]
			if rseq == s.PrintSeq {
				s.PrintOpen = false
			}
			settled := s.State == SaleResolved // while Printify was being asked
			if settled && e["outcome"] == "failure" {
				continue // no print order, and nothing owed
			}
			if e["outcome"] == "success" {
				s.State, s.Needs, s.PrintifyID = SaleHeld, "", entry.Str(res["printify_order_id"])
			}
			if e["outcome"] != "success" || res["needs"] != nil {
				needs(s, NeedsRefund)
			}
			if settled && e["outcome"] == "success" {
				s.State, s.Needs = SaleNeeds, joinNeeds("a person: it was settled while its print order was being placed, so the buyer could get both", s.Needs)
			}
		case e["action"] == ResolveAction && e["kind"] == "result" && e["outcome"] == "success":
			r, _ := res["result"].(map[string]any)
			s := byID[entry.Str(r["order_id"])]
			switch {
			case s == nil || s.Resolvable(entry.Str(r["resolution"])) != nil:
			case r["resolution"] == "retry":
				s.State, s.Needs = SalePaid, ""
			case r["resolution"] == "reopen":
				s.State, s.Needs = SaleNeeds, "a person: it was settled before and has been reopened; a retry would print it on top of that"
			case s.OnlyOverpaid(): // the print order was never in question
				s.owes = ""
			default:
				s.State, s.Needs, s.owes = SaleResolved, "", ""
			}
		}
	}
	for _, s := range out {
		s.Needs = joinNeeds(s.Needs, s.owes)
	}
	return out
}

func joinNeeds(a, b string) string {
	if a == "" || b == "" {
		return a + b
	}
	return a + "; and " + b
}

// OnlyOverpaid says that the order itself is in order and only an overpayment is owed back. The next
// settlement recorded is of that, and the order goes on.
func (s *Sale) OnlyOverpaid() bool {
	return s.owes != "" && (s.State == SalePaid || s.State == SaleHeld)
}

// Resolutions are what resolve_store_order may record.
var Resolutions = []string{"retry", "refunded", "fulfilled", "other", "reopen"}

// Resolvable says why an order cannot be resolved this way now; nil means it can. A paid order that
// waits for its print order can be settled too, and is then not printed.
func (s *Sale) Resolvable(resolution string) error {
	known := false
	for _, r := range Resolutions {
		known = known || r == resolution
	}
	switch {
	case !known:
		return fmt.Errorf("resolution must be one of: %s", strings.Join(Resolutions, ", "))
	case s.State == SaleUnpaid || s.State == SaleExpired || s.State == SalePaid && resolution == "retry":
		return fmt.Errorf("order %s is %q: there is nothing to resolve", s.OrderID, s.State)
	case resolution == "reopen" && s.State != SaleResolved:
		return fmt.Errorf("order %s is %q, not settled: there is nothing to reopen", s.OrderID, s.State)
	case resolution == "retry" && s.State == SaleResolved:
		return fmt.Errorf("order %s is already settled (refunded, fulfilled or other): a retry would print it as well. If that is what you want, reopen it first", s.OrderID)
	case resolution == "retry" && s.PaidSeq == 0:
		return fmt.Errorf("order %s was not paid in full, so it cannot be printed", s.OrderID)
	case resolution == "retry" && s.PrintifyID != "":
		return fmt.Errorf("Printify already holds order %s as %s; a retry would order it twice", s.OrderID, s.PrintifyID)
	}
	return nil
}

// StoreSettings are the wallet store's own settings, read the same way by the office and the
// storefront toolset.
type StoreSettings struct {
	OfficeURL       string // where buyers reach this office
	TaxPercent      int64  // set aside for tax when an order's cost is worked out
	QuotesPerMinute int    // printed orders priced with Printify per minute, over all buyers
	// PaymentsPerMinute is how many signed payments are looked up on the chain, over all buyers.
	PaymentsPerMinute int
}

// ReadStoreSettings reads them. why says why the store is off, when it is.
func ReadStoreSettings(env func(string) string) (set StoreSettings, why string) {
	switch env("SHOP_WALLET") {
	case "", "off":
		return set, "SHOP_WALLET is not set to testnet"
	case "testnet":
	default:
		return set, "SHOP_WALLET: want testnet or off; selling for real money is its own reviewed change"
	}
	if env("SHOP") != "testnet" {
		return set, "SHOP_WALLET needs SHOP=testnet"
	}
	u, err := url.Parse(env("OFFICE_URL"))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		return set, "OFFICE_URL must be this office's https address"
	}
	set = StoreSettings{OfficeURL: "https://" + u.Host, TaxPercent: 15, QuotesPerMinute: 10, PaymentsPerMinute: 60}
	if v := env("SHOP_PRINT_TAX_PERCENT"); v != "" {
		if set.TaxPercent, err = strconv.ParseInt(v, 10, 64); err != nil || set.TaxPercent < 0 || set.TaxPercent > 30 {
			return set, "SHOP_PRINT_TAX_PERCENT must be a whole number from 0 to 30"
		}
	}
	for name, n := range map[string]*int{"SHOP_QUOTES_PER_MINUTE": &set.QuotesPerMinute, "SHOP_PAYMENTS_PER_MINUTE": &set.PaymentsPerMinute} {
		if v := env(name); v != "" {
			if *n, err = strconv.Atoi(v); err != nil || *n < 1 {
				return set, name + " must be a whole number, 1 or more"
			}
		}
	}
	return set, ""
}
