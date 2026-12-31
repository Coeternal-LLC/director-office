package storefront

import (
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/printify"
	journal "github.com/Coeternal-LLC/director-office/go/internal/store"
)

// Minimal observations for the former "shop print order" and
// "resolve_store_order" cases. A missing result is uncertain on restart.
// These records contain no private fields, and cannot dispatch a retry.
type printObservation struct {
	Order             string
	Action            string
	Attempt           int
	Absent            bool // synthetic lookup by external reference found no order
	PrinterID, Status string
	Line              printify.LineItem
	Cost              printCost
}

type printReview struct {
	paymentReview
	attempt   int
	pending   bool
	printerID string
}

func (c walletCase) replay(scan walletScan, rows ...printObservation) (printReview, error) {
	p, err := c.watch(scan)
	if err != nil {
		return printReview{}, err
	}
	r := printReview{paymentReview: p}
	for _, e := range rows {
		if e.Order != c.order {
			return printReview{}, invalid
		}
		switch e.Action {
		case "intent":
			if r.stage != paid || r.pending || r.printerID != "" || e.Attempt != r.attempt+1 || e.Line != c.estimate.Item {
				return printReview{}, invalid
			}
			r.stage, r.attempt, r.pending = needs, e.Attempt, true
		case "readback":
			if !r.pending || e.Attempt != r.attempt {
				return printReview{}, invalid
			}
			r.pending, r.printerID = false, e.PrinterID
			// Even a valid hold needs investigation if someone recorded a
			// settlement while waiting for the printer to respond.
			if r.stage != resolved && e.PrinterID != "" && e.Line == c.estimate.Item &&
				(e.Status == "on-hold" || e.Status == "pending") && e.Cost.within(c.estimate.Limit) {
				r.stage = held
			} else {
				r.stage = needs
			}
		case "retry":
			if r.stage != needs || p.stage != paid ||
				r.printerID != "" || e.Attempt != r.attempt || !e.Absent {
				return printReview{}, invalid
			}
			r.stage, r.pending = paid, false
		case "reopen":
			if r.stage != resolved {
				return printReview{}, invalid
			}
			r.stage = needs
		case "refunded", "fulfilled", "other":
			switch {
			case r.owed > 0 && (r.stage == paid || r.stage == held):
				r.owed = 0 // resolving the excess does not settle the product
			case r.stage == paid || r.stage == needs || r.stage == held:
				r.stage, r.owed = resolved, 0
			default:
				return printReview{}, invalid
			}
		default:
			return printReview{}, invalid
		}
	}
	return r, nil
}

func (c walletCase) observations() (printObservation, printObservation) {
	open := printObservation{Order: c.order, Action: "intent", Attempt: 1, Line: c.estimate.Item}
	answer := printObservation{Order: c.order, Action: "readback", Attempt: 1, Line: c.estimate.Item, PrinterID: "mock-1", Status: "on-hold", Cost: printCost{1200, 500, 170}}
	return open, answer
}

func TestWalletPaymentToHold(t *testing.T) {
	c := newWalletCase(t)
	request, answer := c.observations()
	full := c.scan(0, 12_500_000, 12_500_000)
	for _, amount := range []int64{0, 1, 12_499_999} {
		if _, err := c.replay(c.scan(0, amount, amount), request); err == nil {
			t.Fatal("print intent before confirmed payment")
		}
	}
	for _, status := range []string{"on-hold", "pending"} {
		answer.Status = status
		if v, err := c.replay(full, request, answer); err != nil || v.stage != held || v.pending {
			t.Fatal("expected verified hold")
		}
	}
	for _, alter := range []func(*printObservation){
		func(e *printObservation) { e.Line.ProductID = "other" },
		func(e *printObservation) { e.Line.VariantID++ },
		func(e *printObservation) { e.Line.Quantity++ },
		func(e *printObservation) { e.Status = "in-production" },
		func(e *printObservation) { e.Cost.Item = 0 },
		func(e *printObservation) { e.Cost.Shipping = -1 },
		func(e *printObservation) { e.Cost.Tax = 301 },
	} {
		bad := answer
		alter(&bad)
		if v, err := c.replay(full, request, bad); err != nil || v.stage != needs {
			t.Fatal("unexpected printer result cleared")
		}
		retry := printObservation{Order: c.order, Action: "retry", Attempt: 1, Absent: true}
		if _, err := c.replay(full, request, bad, retry); err == nil {
			t.Fatal("printer ID already exists")
		}
	}
}

func TestWalletInterruptedHoldReplay(t *testing.T) {
	c := newWalletCase(t)
	request, answer := c.observations()
	full := c.scan(0, 12_500_000, 12_500_000)
	dir := t.TempDir()
	log, err := journal.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Use the real Go JSONL reader on a disposable unsigned fixture, with
	// the process interruption represented by an intent with no result.
	appendRow := func(e printObservation) {
		t.Helper()
		v, err := jcs.Plain(e)
		if err != nil {
			t.Fatal(err)
		}
		if err := log.Append(v.(entry.Entry)); err != nil {
			t.Fatal(err)
		}
	}
	restart := func() printReview {
		t.Helper()
		log, err = journal.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		var history []printObservation
		for _, b := range log.Lines(0, 100) {
			var e printObservation
			if !decode(b, &e) {
				t.Fatal("malformed history")
			}
			history = append(history, e)
		}
		r, err := c.replay(full, history...)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	appendRow(request)
	for range 2 {
		if r := restart(); r.stage != needs || !r.pending || r.attempt != 1 || log.Len() != 1 {
			t.Fatal("unanswered attempt resubmitted")
		}
	}
	retry := printObservation{Order: c.order, Action: "retry", Attempt: 1}
	if _, err := c.replay(full, request, retry); err == nil {
		t.Fatal("blind retry")
	}
	retry.Absent = true
	appendRow(retry)
	second := request
	second.Attempt++
	appendRow(second)
	if _, err := c.replay(full, request, retry, second, answer); err == nil {
		t.Fatal("late answer matched wrong attempt")
	}
	answer.Attempt++
	appendRow(answer)
	for range 2 {
		if r := restart(); r.stage != held || r.pending || r.attempt != 2 || log.Len() != 4 {
			t.Fatal("hold not stable through replay")
		}
	}
}

func TestWalletResolutionAndOverpayment(t *testing.T) {
	c := newWalletCase(t)
	part := c.scan(time.Hour, 400_000, 400_000)
	if _, err := c.replay(part, printObservation{Order: c.order, Action: "retry", Absent: true}); err == nil {
		t.Fatal("partial payment could reopen printing")
	}
	request, answer := c.observations()
	extra := c.scan(0, 13_400_000, 13_400_000)
	settled := printObservation{Order: c.order, Action: "refunded"}
	if r, err := c.replay(extra, request, answer); err != nil || r.owed != 900_000 || r.stage != held {
		t.Fatal("excess lost")
	}
	if r, err := c.replay(extra, request, answer, settled); err != nil || r.owed != 0 || r.stage != held {
		t.Fatal("excess resolution affected product")
	}
	full := c.scan(0, 12_500_000, 12_500_000)
	if r, err := c.replay(full, request, settled, answer); err != nil || r.stage != needs {
		t.Fatal("settled during print")
	}
	retry := printObservation{Order: c.order, Action: "retry", Attempt: 1, Absent: true}
	for _, rows := range [][]printObservation{
		{settled, request}, {request, settled, retry}, {request, answer, retry}, {request, request},
		{request, {Order: "other", Action: "refunded"}},
	} {
		if _, err := c.replay(full, rows...); err == nil {
			t.Fatal("crossed or duplicate settlement")
		}
	}
	reopen := printObservation{Order: c.order, Action: "reopen"}
	if r, err := c.replay(full, request, settled, reopen); err != nil || r.stage != needs {
		t.Fatal("reopen should require review")
	}
}
