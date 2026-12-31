package merchant

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/Coeternal-LLC/director-office/go/internal/action"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/stripe"
)

type refundRequest struct {
	Action   string `json:"action"`
	Seller   string `json:"seller"`
	Order    string `json:"order_id"`
	Session  string `json:"session"`
	Payment  string `json:"payment_intent"`
	Amount   int64  `json:"amount_cents"`
	Evidence string `json:"return_evidence_sha256"`
	Nonce    string `json:"nonce,omitempty"`
}

func (s *service) refund(ctx context.Context, raw json.RawMessage, run action.Run) (any, error) {
	var q refundRequest
	if s.processor == nil || !exact(raw, &q) || q.Seller != "spirit" || !slug.MatchString(q.Order) || !digest.MatchString(q.Evidence) ||
		!slug.MatchString(q.Session) || !strings.HasPrefix(q.Session, "cs_test_") || !slug.MatchString(q.Payment) || !strings.HasPrefix(q.Payment, "pi_") ||
		q.Amount < 1 || q.Amount > 99999999 {
		return nil, denied
	}
	// Only the assigned account and payment identify the obligation. New
	// evidence, approval, order aliases or prices cannot create a second.
	ref, err := jcs.Hash([]string{"coeternal/refund/v1", s.account, q.Payment})
	if err != nil {
		return nil, denied
	}
	plan := action.Plan{Capability: "1.10", Company: q.Seller, Account: s.account, Operation: q.Action, Payload: q}
	submit := q.Action == "refund"
	if submit {
		if q.Nonce != "" {
			return nil, denied
		}
		plan.Key, plan.Amount, plan.Unit = ref, q.Amount, "usd_cent"
	} else if !slug.MatchString(q.Nonce) {
		return nil, denied
	}
	return run(plan, func(id string) (any, error) {
		if action.Check(ctx, id) != nil {
			return nil, denied
		}
		charge := stripe.Charge{Account: s.account, Order: q.Order, Session: q.Session, Intent: q.Payment, Cents: q.Amount}
		refund, status, err := s.processor.Refund(charge, ref, submit, func() error { return action.Check(ctx, id) })
		if err != nil {
			return nil, uncertain
		}
		return object{"order_id": q.Order, "reference": ref, "refund": refund, "amount_cents": q.Amount, "currency": "usd", "status": status}, nil
	})
}
