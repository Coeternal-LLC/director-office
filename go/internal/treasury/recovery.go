package treasury

import (
	"context"
	"slices"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/action"
	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/treasury/rail"
)

// A separately authorized exclusive cutover. An outstanding or unobserved
// send at the previous processor blocks entry. This profile is unusable by
// the online adapter. The recovery process never signs or broadcasts.
type cutover struct {
	OfficeHead string      `json:"office_head"`
	Fence      string      `json:"fence"`
	Register   string      `json:"register"`
	Clear      bool        `json:"no_pending"`
	Prior      []discharge `json:"prior"`
}
type Reservation struct {
	At      int64     `json:"at"`
	Request e.Request `json:"request"`
}

// Recover requires the external register's last head. The caller holds the
// exclusive lock and commits the new reservation durably before release.
func Recover(o *e.Office, history []Reservation, request e.Request, anchor, fence string, commit func(Reservation) error) (any, error) {
	var s schedule
	if len(o.Routes) != 1 || e.Decode(o.Routes["settlement"], &s) != nil || s.Recovery == nil || commit == nil || len(history) > 128 {
		return nil, e.Denied
	}
	c, w := s.Recovery, s.Rail.Wallet
	if !e.Digest(c.OfficeHead) || !e.Digest(c.Register) || !c.Clear || !e.Digest(fence) || c.Fence != fence ||
		w.Socket != "" || w.App != "" || w.Compose != "" || s.Rail.RPC != "" || w.Gas == w.Payer {
		return nil, e.Denied
	}
	if _, err := rail.Address(w.Payer); err != nil {
		return nil, e.Denied
	}
	if _, err := rail.Address(w.Gas); err != nil {
		return nil, e.Denied
	}
	head, previous, prior := o.Pin, int64(1), c.Prior
	now := o.Clock().Unix()
	for i, entry := range append(slices.Clone(history), Reservation{now, request}) {
		current := i == len(history)
		var r release
		if e.Decode(entry.Request.Body, &r) != nil || r.Shutdown.Trading != c.Fence || r.Previous != head || entry.At < previous || entry.At > now ||
			len(r.Paid) != len(c.Prior)+i || !slices.Equal(r.Paid[:len(prior)], prior) || current && anchor != head ||
			!current && r.Next == nil {
			return nil, e.Denied
		}
		// Use historical time only to replay prior evidence. The new operation
		// uses the live clock both before and after durable reservation.
		local := *o
		if !current {
			local.Clock = func() time.Time { return time.Unix(entry.At, 0) }
		}
		j := e.Job{Office: &local, Request: entry.Request, Context: context.Background()}
		j.Run = func(plan action.Plan, export func(string) (any, error)) (any, error) {
			if plan.Capability != "8.7" {
				return nil, e.Denied
			}
			if !current {
				return nil, nil
			}
			return export(plan.Key)
		}
		next, err := jcs.Hash(entry)
		if err != nil {
			return nil, e.Denied
		}
		out, err := s.admit(j, r, func(id string, remaining int64) (any, error) {
			if commit(entry) != nil || j.Current(id) != nil {
				return nil, e.Uncertain
			}
			result := map[string]any{"head": next, "case": s.Case, "id": id, "status": "accounts_reconciled", "trading_stopped": true, "broadcast": false}
			if r.Next != nil {
				p := r.Next
				if now < p.Start || j.Clock().Unix() >= p.Stop {
					return nil, e.Uncertain
				}
				nonce := rail.Nonce(j, "settlement", w.Payer)
				result["status"] = "handoff_only"
				result["instruction"] = map[string]any{"chain": rail.Chain, "asset": rail.Token, "payer": w.Payer, "gas_payer": w.Gas,
					"destination": s.Rail.Payees[p.Payee].Address, "authorization_nonce": eth.Hex(nonce[:]), "payment": p}
			}
			return result, nil
		})
		if err != nil || current {
			return out, err
		}
		head, prior, previous = next, r.Paid, entry.At
	}
	return nil, e.Denied
}
