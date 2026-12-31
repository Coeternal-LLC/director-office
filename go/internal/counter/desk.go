package counter

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	Reserved Stage = "reserved"
	Refunded Stage = "refunded"
	Disputed Stage = "disputed"
)

// Reservation contains the core's original signed agreement. Created is
// true only once, following durable reservation of this request and buyer.
type Reservation struct {
	ID       string
	Contract json.RawMessage
	Stage    Stage
	Created  bool
}

// Observation is current evidence supplied by the payment authority.
type Observation struct {
	Stage Stage
	Link  string
}

// Authority owns the signed form and private records. Reserve must bind
// the exact request to this buyer, verify the grant, cap and terms under
// the writer lock and atomically reserve or return the existing record.
// Checkout is the only operation allowed to initiate a hosted session.
// Observe only rechecks a previous one. The core verifies and persists
// all processor, account, price, settlement and adverse evidence itself.
type Authority interface {
	Fresh(ctx context.Context, formSHA256 string) error
	Reserve(context.Context, Acceptance) (Reservation, error)
	Checkout(ctx context.Context, id string) (Observation, error)
	Observe(ctx context.Context, id string) (Observation, error)
}

type publicDesk struct {
	form      Form
	authority Authority
}

var unavailable = errors.New("counter unavailable")

// NewDesk binds the public workflow to the same core-approved form as New.
func NewDesk(form Form, authority Authority) (Core, error) {
	if authority == nil {
		return nil, unavailable
	}
	d := &publicDesk{form, authority}
	if _, err := New(form, d); err != nil {
		return nil, err
	}
	return d, nil
}

func (d *publicDesk) Fresh(ctx context.Context, pin string) error {
	if ctx.Err() != nil || pin != d.form.SHA256 || d.authority.Fresh(ctx, pin) != nil {
		return unavailable
	}
	return nil
}

func (d *publicDesk) Accept(ctx context.Context, a Acceptance) (Result, error) {
	if !a.Agreed || !validDigest(a.Request) || !utf8.ValidString(a.Name) ||
		a.Name == "" || len(a.Name) > 120 || strings.TrimSpace(a.Name) != a.Name ||
		strings.IndexFunc(a.Name, unicode.IsControl) >= 0 || d.Fresh(ctx, a.FormSHA256) != nil {
		return Result{}, unavailable
	}
	record, err := d.authority.Reserve(ctx, a)
	if err != nil || !digest.MatchString(record.ID) || len(record.Contract) == 0 {
		return Result{}, unavailable
	}
	result := Result{Stage: record.Stage, Contract: record.Contract}
	if d.form.Kind == Agreement {
		if record.Stage != Agreed {
			return Result{}, unavailable
		}
		return result, nil
	}
	var status Observation
	switch {
	case record.Created && record.Stage == Reserved:
		if d.Fresh(ctx, a.FormSHA256) != nil {
			return Result{}, unavailable
		}
		status, err = d.authority.Checkout(ctx, record.ID)
		if err != nil || status.Stage != Open {
			return Result{}, unavailable
		}
	case record.Created:
		return Result{}, unavailable
	case record.Stage == Open || record.Stage == Paid:
		// An existing request never starts another checkout. Avoid stale
		// links and payment claims after a refund, dispute or suspension.
		status, err = d.authority.Observe(ctx, record.ID)
		if err != nil || (record.Stage == Paid && status.Stage == Open) {
			return Result{}, unavailable
		}
	case record.Stage == Reserved || record.Stage == Refunded || record.Stage == Disputed:
		return result, nil
	default:
		return Result{}, unavailable
	}
	if d.Fresh(ctx, a.FormSHA256) != nil {
		return Result{}, unavailable
	}
	result.Stage = status.Stage
	switch status.Stage {
	case Open:
		if !checkoutURL(status.Link) {
			return Result{}, unavailable
		}
		result.Link = status.Link
	case Paid, Refunded, Disputed:
	default:
		return Result{}, unavailable
	}
	return result, nil
}
