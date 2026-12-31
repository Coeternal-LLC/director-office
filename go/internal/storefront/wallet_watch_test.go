package storefront

import (
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	"github.com/Coeternal-LLC/director-office/go/internal/shop"
)

// Only the original USD offer is submitted to the in-memory storefront
// fixture. The Sepolia observations below are counterfactual and never
// constitute payment, fulfillment, or authority to act on that USD receipt.
type walletCase struct {
	order      string
	deadline   time.Time
	estimate   printEstimate
	comparison Payment
}

func newWalletCase(t *testing.T) walletCase {
	t.Helper()
	w := newReview(t)
	q, err := w.quote(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	v := post(t, w.core, "/orders", order(customer))
	if v.Invoice != nil || v.Status != "received" || !matches(*w.saved, q.Offer) || w.requests != 0 {
		t.Fatal("USD receipt mismatch")
	}
	w.closed = true
	w.limit(1)
	if again := post(t, w.core, "/orders", order(customer)); again.Receipt.OrderID != v.Receipt.OrderID || w.accepts != 1 {
		t.Fatal("duplicate after closure")
	}
	units := shop.BaseUnits(int64(v.Receipt.PriceCents))
	return walletCase{order: v.Receipt.OrderID, estimate: q, deadline: time.Unix(2_000_000_000, 0).UTC(),
		comparison: Payment{ChainID: chain, Token: testToken, To: eth.ChecksumAddress([20]byte{19: 1}),
			AmountBaseUnits: units.String(), Amount: shop.FormatUSDC(units) + " USDC"}}
}

type walletScan struct {
	Order     string
	Terms     Payment
	At        time.Time
	CaughtUp  bool
	Confirmed int64  // cumulative base units, never a delta
	Balance   *int64 // nil if the independent balance read failed
}

type paymentReview struct {
	stage           string
	confirmed, owed int64
}

const (
	waiting  = "awaiting payment"
	expired  = "expired"
	paid     = "paid"
	needs    = "needs a person"
	held     = "on hold"
	resolved = "resolved"
)

// Replay the watcher outcomes in #46 against the existing shop's grace
// period. A balance ahead of the scan can delay expiry but cannot prove
// payment. Ten minutes bounds the extra wait for a partial payment only.
func (c walletCase) watch(scans ...walletScan) (paymentReview, error) {
	due := shop.BaseUnits(int64(c.estimate.Offer.PriceCents)).Int64()
	cent := shop.BaseUnits(1).Int64()
	grace := c.deadline.Add(shop.ExpiryGrace)
	r := paymentReview{stage: waiting}
	var last time.Time
	for _, s := range scans {
		if r.stage != waiting {
			break
		} // a completed order is no longer watched
		if s.Order != c.order || s.Terms != c.comparison || s.Confirmed < r.confirmed || s.At.Before(last) {
			return paymentReview{}, invalid
		}
		last, r.confirmed = s.At, s.Confirmed
		if r.confirmed >= due {
			r.stage = paid
			if excess := r.confirmed - due; excess >= cent {
				r.owed = excess
			}
			continue
		}
		if !s.CaughtUp || !s.At.After(grace) || s.Balance == nil || *s.Balance < r.confirmed {
			continue
		}
		missed := *s.Balance - r.confirmed
		if *s.Balance >= due || missed > 0 && s.At.Before(grace.Add(10*time.Minute)) {
			continue
		}
		total := r.confirmed
		if missed >= cent {
			total += missed
		}
		r.stage = expired
		if total >= cent {
			r.stage, r.owed = needs, total
		}
	}
	return r, nil
}

func (c walletCase) scan(after time.Duration, confirmed, balance int64) walletScan {
	return walletScan{Order: c.order, Terms: c.comparison, At: c.deadline.Add(after), CaughtUp: true, Confirmed: confirmed, Balance: &balance}
}

func TestWalletLatePayments(t *testing.T) {
	c := newWalletCase(t)
	const due = 12_500_000 // fixture price 1250 cents
	if c.comparison.AmountBaseUnits != "12500000" || c.comparison.Amount != "12.50 USDC" {
		t.Fatal("wrong comparison amount")
	}
	just := shop.ExpiryGrace + time.Second
	end := shop.ExpiryGrace + 10*time.Minute
	behind := c.scan(just, 0, 0)
	behind.CaughtUp = false
	unknown := c.scan(just, 0, 0)
	unknown.Balance = nil
	full := c.scan(end+time.Hour, due, due)
	for _, tc := range []struct {
		name  string
		scans []walletScan
		stage string
		owed  int64
	}{
		{"grace inclusive", []walletScan{c.scan(shop.ExpiryGrace, 0, 0)}, waiting, 0},
		{"outage before scan", []walletScan{behind}, waiting, 0},
		{"unavailable balance", []walletScan{unknown}, waiting, 0},
		{"late before expiry", []walletScan{behind, full}, paid, 0},
		{"already expired", []walletScan{c.scan(just, 0, 0), full}, expired, 0},
		{"same scan twice", []walletScan{c.scan(0, due/2, due/2), c.scan(0, due/2, due/2)}, waiting, 0},
		{"balance never proves payment", []walletScan{c.scan(end, 0, due)}, waiting, 0},
		{"missed full payment recovered", []walletScan{c.scan(end, 0, due), full}, paid, 0},
		{"partial", []walletScan{c.scan(just, 300_000, 300_000)}, needs, 300_000},
		{"unseen partial", []walletScan{c.scan(just, 0, 400_000)}, waiting, 0},
		{"unseen after extra wait", []walletScan{c.scan(end, 0, 400_000)}, needs, 400_000},
		{"seen plus unseen", []walletScan{c.scan(end, 300_000, 500_000)}, needs, 500_000},
		{"dust cannot block forever", []walletScan{c.scan(just, 0, 1), c.scan(end, 0, 2)}, expired, 0},
		{"subcent excess", []walletScan{c.scan(0, due+9999, due+9999)}, paid, 0},
		{"cent excess", []walletScan{c.scan(0, due+10000, due+10000)}, paid, 10000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := c.watch(tc.scans...)
			if err != nil || r.stage != tc.stage || r.owed != tc.owed {
				t.Fatalf("stage %s, owed %d, error %v", r.stage, r.owed, err)
			}
		})
	}
}

func TestWalletWatcherMatchesOrder(t *testing.T) {
	c := newWalletCase(t)
	for _, change := range []func(*walletScan){
		func(s *walletScan) { s.Order = "other" },
		func(s *walletScan) { s.Terms.ChainID = 8453 },
		func(s *walletScan) { s.Terms.To = s.Terms.Token },
		func(s *walletScan) { s.Terms.Token = s.Terms.To },
		func(s *walletScan) { s.Terms.AmountBaseUnits = "12500001" },
		func(s *walletScan) { s.Confirmed = -1 },
		func(s *walletScan) { s.At = s.At.Add(-time.Hour) },
	} {
		s := c.scan(0, 12_500_000, 12_500_000)
		change(&s)
		if _, err := c.watch(c.scan(0, 0, 0), s); err == nil {
			t.Fatal("cross-order or regressing scan")
		}
	}
}
