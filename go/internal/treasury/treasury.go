// Package treasury routes private obligations through the Office executor.
// It holds no alternate journal, recovers no signing key from operator input,
// and mounts no model tool, external listener or autonomous loop.
package treasury

import (
	"context"
	"encoding/json"

	"github.com/Coeternal-LLC/director-office/go/internal/action"
	"github.com/Coeternal-LLC/director-office/go/internal/compute"
	"github.com/Coeternal-LLC/director-office/go/internal/core"
	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
	"github.com/Coeternal-LLC/director-office/go/internal/trust"
	"github.com/Coeternal-LLC/director-office/go/internal/work"
)

func New(env func(string) string, client *core.Client) (action.Handler, error) {
	o, err := e.Load(env, action.Check)
	if err != nil || o == nil {
		return nil, err
	}
	return func(ctx context.Context, input json.RawMessage, run action.Run) (any, error) {
		var r e.Request
		if e.Decode(input, &r) != nil || !e.ID(r.ID) || !o.Available() {
			return nil, e.Denied
		}
		j := e.Job{Office: o, Request: r, Context: ctx, Run: run}
		switch r.Op {
		case "bridge":
			return bridge(j)
		case "value", "gift", "gift_approve", "gift_donate", "gift_credit", "gift_revoke":
			return gift(j)
		case "trust_draft", "trust_direction", "trust_history", "trust_payment_history":
			return trust.Handle(j)
		case "compute_read", "topup", "compute_credit", "infer", "opinion":
			return compute.Handle(j)
		case "inspect":
			if client == nil || len(r.Proofs) != 0 {
				return nil, e.Denied
			}
			var v json.RawMessage
			if err := client.Call("obligations", r.Body, &v); err != nil {
				return nil, e.Denied
			}
			return v, nil
		case "custody", "reconcile":
			return observe(j)
		case "settlement", "settlement_close":
			return settle(j)
		case "pay":
			return pay(j)
		case "x402":
			return buy(j)
		case "tax_fixture", "tax_fixture_draft", "work_search", "work_draft", "work_history", "annual_instruction", "annual_complete":
			return work.Handle(j)
		default:
			return nil, e.Denied
		}
	}, nil
}
