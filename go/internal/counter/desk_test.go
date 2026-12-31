package counter

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

// A single synthetic reservation. No buyer data or processor state leaves
// the test. Reservation must happen before any hosted checkout is attempted.
type reservations struct {
	kind                              Kind
	bound                             Acceptance
	stored                            Reservation
	next                              Stage
	checkouts, observations           int
	closed, loseReply, withdrawOnRead bool
}

func (s *reservations) Fresh(_ context.Context, hash string) error {
	if s.closed || hash != pin {
		return refusal
	}
	return nil
}

func (s *reservations) Reserve(_ context.Context, a Acceptance) (Reservation, error) {
	if s.stored.ID != "" {
		if s.bound != a {
			return Reservation{}, refusal
		}
		return s.stored, nil
	}
	if s.closed {
		return Reservation{}, refusal
	}
	s.bound = a
	s.stored = Reservation{ID: strings.Repeat("c", 64), Contract: contract, Stage: Reserved}
	if s.kind == Agreement {
		s.stored.Stage = Agreed
	}
	v := s.stored
	v.Created = true
	return v, nil
}

const testLink = "https://checkout.stripe.com/c/pay/fixture"

func (s *reservations) Checkout(_ context.Context, id string) (Observation, error) {
	s.checkouts++
	if id != s.stored.ID || s.stored.Stage != Reserved || s.loseReply {
		return Observation{}, refusal
	}
	s.stored.Stage = Open
	return Observation{Open, testLink}, nil
}

func (s *reservations) Observe(_ context.Context, id string) (Observation, error) {
	s.observations++
	if id != s.stored.ID {
		return Observation{}, refusal
	}
	s.closed = s.withdrawOnRead
	s.stored.Stage = s.next
	// A stale URL on a non-open observation must never reach the buyer.
	return Observation{s.next, testLink}, nil
}

func publicCounter(t *testing.T, s *reservations) http.Handler {
	t.Helper()
	f := form()
	f.Kind = s.kind
	if f.Kind == Print {
		f.Principal = "Word"
	}
	if s.kind != Agreement {
		f.AmountCents = 1250
		f.TestMode = true
	}
	d, err := NewDesk(f, s)
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(f, d)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestAgreementCopyAndExactBuyer(t *testing.T) {
	s := &reservations{kind: Agreement}
	h := publicCounter(t, s)
	body := submissionBody(secret)
	for range 2 {
		w := run(t, h, "POST", "/accept", body)
		if w.Code != 200 || !strings.Contains(w.Body.String(), "Both the terms") || !strings.Contains(w.Body.String(), "fixture") {
			t.Fatal("missing signed copy")
		}
	}
	w := run(t, h, "POST", "/accept", strings.Replace(body, "%3Cscript%3E", "Other", 1))
	if w.Code != 409 || strings.Contains(w.Body.String(), secret) || s.checkouts != 0 || s.observations != 0 {
		t.Fatal("buyer changed or agreement reached processor")
	}
}

func TestOneSessionRecheckedAfterPayment(t *testing.T) {
	for _, adverse := range []Stage{Refunded, Disputed} {
		t.Run(string(adverse), func(t *testing.T) {
			s := &reservations{kind: Support}
			h := publicCounter(t, s)
			post := func() string {
				t.Helper()
				w := run(t, h, "POST", "/accept", submissionBody(secret))
				if w.Code != 200 || !strings.Contains(w.Body.String(), "fixture") {
					t.Fatal("missing copy")
				}
				return w.Body.String()
			}
			s.next = Open
			for range 2 {
				if !strings.Contains(post(), testLink) {
					t.Fatal("missing verified open checkout")
				}
			}
			s.next = Paid
			if body := post(); !strings.Contains(body, "Payment received.") || strings.Contains(body, testLink) {
				t.Fatal("paid status or stale checkout link")
			}
			s.next = adverse
			for range 2 {
				if body := post(); strings.Contains(body, testLink) || strings.Contains(body, "Payment received.") || !strings.Contains(body, "Do not repeat payment") {
					t.Fatal("adverse evidence not reflected")
				}
			}
			if s.checkouts != 1 || s.observations != 3 {
				t.Fatalf("opens %d, lookups %d", s.checkouts, s.observations)
			}
		})
	}
}

func TestUncertainSessionAndWithdrawal(t *testing.T) {
	s := &reservations{kind: Print, loseReply: true}
	h := publicCounter(t, s)
	if w := run(t, h, "POST", "/accept", submissionBody(secret)); w.Code != 409 || strings.Contains(w.Body.String(), secret) {
		t.Fatal("uncertain session reported open")
	}
	s.loseReply = false
	if w := run(t, h, "POST", "/accept", submissionBody(secret)); w.Code != 200 || !strings.Contains(w.Body.String(), "Do not repeat payment") || s.checkouts != 1 || s.observations != 0 {
		t.Fatal("lost reply was retried")
	}

	for _, next := range []Stage{Open, Paid} {
		s = &reservations{kind: Print, next: next, withdrawOnRead: true}
		h = publicCounter(t, s)
		if w := run(t, h, "POST", "/accept", submissionBody(secret)); w.Code != 200 {
			t.Fatal("opening checkout")
		}
		for range 2 {
			if w := run(t, h, "POST", "/accept", submissionBody(secret)); w.Code != 200 || strings.Contains(w.Body.String(), testLink) || strings.Contains(w.Body.String(), "Payment received.") != (next == Paid) {
				t.Fatal("withdrawal raced status")
			}
		}
		if s.checkouts != 1 || s.observations != 2 {
			t.Fatal("expected only readbacks after withdrawal")
		}
	}
}

func TestBadBuyerOrFormNeverReserved(t *testing.T) {
	s := &reservations{kind: Agreement}
	d, err := NewDesk(form(), s)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", " Alex", "Alex ", "Ab\nCd", strings.Repeat("é", 61), "\xff"} {
		if _, err := d.Accept(t.Context(), Acceptance{name, secret, pin, true}); err == nil {
			t.Errorf("bad name %q", name)
		}
	}
	if _, err := d.Accept(t.Context(), Acceptance{"Alex", secret, secret, true}); err == nil || s.stored.ID != "" {
		t.Fatal("mismatched form")
	}
	f := form()
	f.Kind = "invoice"
	if _, err := NewDesk(f, s); err == nil {
		t.Fatal("private invoice mounted")
	}
}

func TestWrongPublicProjection(t *testing.T) {
	for _, change := range []func(*Form){
		func(f *Form) { f.Principal = "Word" },
		func(f *Form) { f.AmountCents = 300 },
		func(f *Form) { f.Kind = Print; f.AmountCents = 100 },
		func(f *Form) { f.Kind = Support },
		func(f *Form) { f.Kind = Support; f.AmountCents = 100_000_000 },
		func(f *Form) { f.Title = "Two\nlines" },
		func(f *Form) { f.Terms = "  " },
		func(f *Form) { f.SHA256 = strings.Repeat("0", 64) },
	} {
		f := form()
		change(&f)
		if _, err := NewDesk(f, &reservations{}); err == nil {
			t.Fatal("inconsistent core projection")
		}
	}
}

func TestPaidCannotReopen(t *testing.T) {
	s := &reservations{kind: Support, next: Paid}
	h := publicCounter(t, s)
	for range 2 {
		if w := run(t, h, "POST", "/accept", submissionBody(secret)); w.Code != 200 {
			t.Fatal("checkout flow failed")
		}
	}
	s.next = Open
	if w := run(t, h, "POST", "/accept", submissionBody(secret)); w.Code != 409 || strings.Contains(w.Body.String(), testLink) || s.checkouts != 1 {
		t.Fatal("paid checkout reopened")
	}
}
