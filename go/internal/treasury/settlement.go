package treasury

import (
	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
	"github.com/Coeternal-LLC/director-office/go/internal/treasury/rail"
	"net/http"
)

// One independently pinned final schedule. Ordinary grants, wallets, debtor
// priorities, timing and settlement destinations are never inferred.
type schedule struct {
	Recovery      *cutover     `json:"recovery,omitempty"`
	Case          string       `json:"case"`
	Instrument    string       `json:"instrument"`
	Trigger       string       `json:"trigger"`
	Ground        string       `json:"ground"`
	Determination string       `json:"determination,omitempty"`
	Access        string       `json:"record_access"`
	Inventory     string       `json:"inventory"`
	Priority      string       `json:"priority_order"`
	Total         int64        `json:"total_micro"`
	Lines         []line       `json:"lines"`
	Rail          paymentRoute `json:"base"`
}
type line struct {
	ID         string `json:"id"`
	Payee      string `json:"payee"`
	Obligation string `json:"obligation"`
	Priority   int    `json:"priority"`
	Residual   string `json:"residual_authority,omitempty"`
	Units      int64  `json:"amount_micro"`
}
type discharge struct {
	ID          string `json:"id"`
	Transaction string `json:"transaction"`
	Payment     string `json:"payment"`
	Received    string `json:"received"`
}
type release struct {
	Surplus  *surplus `json:"surplus,omitempty"`
	Previous string   `json:"previous,omitempty"`
	// Separate signed evidence for the external stop, not merely the Office
	// service marker or a statement by the person ordering the transfer.
	Shutdown struct {
		Trading     string `json:"trading"`
		Credentials string `json:"credentials"`
		Vendors     string `json:"vendors"`
		Jobs        string `json:"jobs"`
		Transfers   string `json:"transfers"`
		ExitRoles   string `json:"exit_roles"`
	} `json:"shutdown"`
	Clearance  string      `json:"clearance"`
	OpenClaims bool        `json:"open_claims"`
	Reserved   int64       `json:"reserved_micro"`
	InTransit  bool        `json:"in_transit"`
	Paid       []discharge `json:"paid"`
	Next       *payment    `json:"next,omitempty"`
	Accounts   string      `json:"accounts,omitempty"`
	Retained   string      `json:"retained,omitempty"`
}

func (s schedule) check(j e.Job, r release) (int64, error) {
	stop := r.Shutdown
	for _, d := range []string{s.Instrument, s.Ground, s.Access, s.Inventory, s.Priority, r.Clearance,
		stop.Trading, stop.Credentials, stop.Vendors, stop.Jobs, stop.Transfers, stop.ExitRoles} {
		if !e.Digest(d) {
			return 0, e.Denied
		}
	}
	switch s.Trigger {
	case "irreparable_verification":
		if !e.Digest(s.Determination) {
			return 0, e.Denied
		}
	case "other_company_final", "other_company_ceased", "permanent_prohibition":
		if s.Determination != "" {
			return 0, e.Denied
		}
	default:
		return 0, e.Denied
	}
	if !e.ID(s.Case) || s.Total < 0 || s.Total > e.Max || len(s.Lines) > 128 || len(r.Paid) > len(s.Lines) ||
		r.InTransit || r.Reserved < 0 {
		return 0, e.Denied
	}
	// Additional inventory may be held aside while paying debts. It still
	// blocks residuals and closure and must be resolved before a cutover.
	if r.Surplus != nil && (r.Next == nil || s.Recovery != nil || r.Surplus.inventory(s.Total) < 0 || s.Rail.Payees[r.Next.Payee].Purpose != "debt") {
		return 0, e.Denied
	}
	used := map[string]bool{s.Case: true}
	priority := 0
	residual := false
	remaining, total := s.Total, s.Total
	for i, x := range s.Lines {
		dest := s.Rail.Payees[x.Payee]
		if _, err := rail.Address(dest.Address); err != nil || !e.ID(x.ID) || !e.ID(x.Payee) || !e.Digest(x.Obligation) ||
			!e.Digest(dest.Terms) || x.Units <= 0 || x.Units > total || dest.Limit < x.Units || used[x.ID] || used[x.Obligation] ||
			dest.Address == s.Rail.Wallet.Payer || dest.Address == s.Rail.Wallet.Gas {
			return 0, e.Denied
		}
		used[x.ID], used[x.Obligation] = true, true
		total -= x.Units
		switch dest.Purpose {
		case "debt":
			if residual || x.Priority <= 0 || x.Priority < priority || x.Residual != "" {
				return 0, e.Denied
			}
			priority = x.Priority
		case "residual":
			if x.Priority != 0 || !e.Digest(x.Residual) {
				return 0, e.Denied
			}
			residual = true
		default:
			return 0, e.Denied
		}
		if i < len(r.Paid) {
			p := r.Paid[i]
			if p.ID != x.ID || !rail.TxID(p.Transaction) || !e.Digest(p.Payment) || !e.Digest(p.Received) {
				return 0, e.Denied
			}
			for _, id := range []string{p.Transaction, p.Payment, p.Received} {
				if used[id] {
					return 0, e.Denied
				}
				used[id] = true
			}
			remaining -= x.Units
		} else if i == len(r.Paid) {
			p := r.Next
			if j.Op != "settlement" || j.ID != x.ID || p == nil || p.Payee != x.Payee || p.Units != x.Units ||
				p.Invoice != x.Obligation || p.Work != nil || !validPayment(j, s.Rail, *p, dest) ||
				r.Reserved > remaining-x.Units || residual && (r.OpenClaims || r.Reserved != 0) ||
				r.Accounts != "" || r.Retained != "" {
				return 0, e.Denied
			}
		}
	}
	if total != 0 {
		return 0, e.Denied
	}
	if len(r.Paid) == len(s.Lines) && (j.Op != "settlement_close" || j.ID != s.Case || r.Next != nil ||
		!e.Digest(r.Accounts) || !e.Digest(r.Retained) || r.OpenClaims || r.Reserved != 0) {
		return 0, e.Denied
	}
	return remaining, nil
}
func settle(j e.Job) (any, error) { return settleUsing(j, rail.Transport()) }

func settleUsing(j e.Job, client *http.Client) (any, error) {
	var s schedule
	var r release
	if e.Decode(j.Routes["settlement"], &s) != nil || e.Decode(j.Body, &r) != nil {
		return nil, e.Denied
	}
	if s.Recovery != nil || r.Previous != "" {
		return nil, e.Denied
	}
	return s.admit(j, r, func(id string, remaining int64) (any, error) {
		rpc := rail.RPC{URL: s.Rail.RPC, Client: client}
		payer := s.Rail.Wallet.Payer
		paid := make([]rail.Discharge, len(r.Paid))
		for i, p := range r.Paid {
			original, x := j, s.Lines[i]
			original.ID = x.ID
			paid[i] = rail.Discharge{Transaction: p.Transaction, Payee: s.Rail.Payees[x.Payee].Address,
				Units: x.Units, Nonce: rail.Nonce(original, "settlement", payer)}
		}
		current := func() error {
			if j.Current(id) != nil || r.Next != nil && j.Clock().Unix() >= r.Next.Stop {
				return e.Denied
			}
			return nil
		}
		if err := rpc.Settlement(j.Context, payer, r.Surplus.inventory(remaining), paid, current); err != nil {
			return nil, err
		}
		if r.Next == nil {
			return map[string]any{"status": "accounts_reconciled", "case": s.Case, "trading_stopped": true}, nil
		}
		wallet, err := rail.Open(j, "settlement", "", s.Rail.Wallet)
		if err != nil {
			return nil, err
		}
		return send(j, id, s.Rail, *r.Next, s.Rail.Payees[r.Next.Payee], wallet, rpc)
	})
}

func (s schedule) admit(j e.Job, r release, perform func(string, int64) (any, error)) (any, error) {
	remaining, err := s.check(j, r)
	if err != nil {
		return nil, err
	}
	roles := []string{"holder", "representative", "shutdown", "review"}
	if len(r.Paid) > 0 {
		roles = append(roles, "observer", "recipient")
	} else if r.Surplus != nil {
		roles = append(roles, "observer")
	}
	if s.Recovery != nil {
		roles = append(roles, "custodian")
	}
	unit, amount := "", int64(0)
	if r.Next != nil {
		roles = append(roles, "screening")
		unit, amount = "usdc_micro", r.Next.Units
	}
	return j.Do("8.7", j.Op, unit, amount, roles, func(id string) (any, error) { return perform(id, remaining) })
}
