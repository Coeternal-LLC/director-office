// Package trust handles instruments and evidence, never bank credentials.
// Depositing a draft is distinct from trustee delivery and performance.
package trust

import (
	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

type route struct {
	Instrument string            `json:"instrument"`
	Trustee    string            `json:"trustee"`
	Recipient  string            `json:"recipient"`
	System     string            `json:"system"`
	Currency   string            `json:"currency"`
	Limit      int64             `json:"limit_cents"`
	Payees     map[string]string `json:"payees"`
}
type instrument struct {
	Action    string `json:"action"`
	Deed      string `json:"deed"`
	Previous  string `json:"previous"`
	Principal string `json:"principal"`
	Trustee   string `json:"trustee"`
	Document  string `json:"document"`
	Effective int64  `json:"effective"`
	Expires   int64  `json:"expires"`
}

func Handle(j e.Job) (any, error) {
	var r route
	if j.Company != "spirit" || e.Decode(j.Routes["trust"], &r) != nil || !e.Digest(r.Instrument) ||
		!e.ID(r.Trustee) || !e.ID(r.System) || r.Currency != "USD" || r.Limit <= 0 || r.Limit > e.Max {
		return nil, e.Denied
	}
	switch j.Op {
	case "trust_draft", "trust_history":
		var h struct {
			Instrument instrument `json:"instrument"`
			Events     []e.Letter `json:"events"`
		}
		if e.Decode(j.Body, &h) != nil {
			return nil, e.Denied
		}
		p := h.Instrument
		if !e.Digest(p.Deed) || p.Principal != j.Company || p.Trustee != r.Trustee || !e.Digest(p.Document) ||
			p.Effective <= 0 || p.Effective >= p.Expires || p.Expires > e.Max {
			return nil, e.Denied
		}
		roles := []string{"member", "spirit"}
		switch p.Action {
		case "establish":
			if p.Deed != r.Instrument || p.Previous != "" {
				return nil, e.Denied
			}
		case "amend":
			if p.Previous != r.Instrument || p.Deed == p.Previous {
				return nil, e.Denied
			}
		case "revoke":
			if p.Deed != r.Instrument || p.Previous != r.Instrument {
				return nil, e.Denied
			}
		default:
			return nil, e.Denied
		}
		if j.Op == "trust_draft" {
			if len(h.Events) != 0 || j.Clock().Unix() >= p.Expires {
				return nil, e.Denied
			}
			return j.Do("8.5", "instrument", "", 0, roles, func(id string) (any, error) {
				if j.Clock().Unix() >= p.Expires {
					return nil, e.Denied
				}
				return j.Draft(id, r.Recipient)
			})
		}
		if len(j.Proofs) != 0 {
			return nil, e.Denied
		}
		// Revocation requires proof of delivery, never a trustee veto.
		roles = append(roles, "witness")
		if p.Action != "revoke" {
			roles = append(roles, "trustee")
		}
		if len(h.Events) != len(roles) {
			return nil, e.Denied
		}
		head, err := jcs.Hash(p)
		if err != nil {
			return nil, e.Denied
		}
		at := int64(1)
		for i, l := range h.Events {
			if l.Kind != []string{"approve", "sign", "deliver", "assent"}[i] {
				return nil, e.Denied
			}
			head, err = j.Advance("instrument", head, roles[i], at, l)
			if err != nil {
				return nil, err
			}
			at = l.At
		}
		return map[string]any{"recorded": p.Action, "last_evidence": head, "late": at >= p.Expires, "effective_at": max(p.Effective, at), "legal_effect": "unresolved"}, nil
	case "trust_direction", "trust_payment_history":
		var p Direction
		var events []e.Letter
		if j.Op == "trust_payment_history" {
			var h struct {
				Direction Direction  `json:"direction"`
				Events    []e.Letter `json:"events"`
			}
			if e.Decode(j.Body, &h) != nil || len(j.Proofs) > 0 {
				return nil, e.Denied
			}
			p, events = h.Direction, h.Events
		} else if e.Decode(j.Body, &p) != nil {
			return nil, e.Denied
		}
		if p.ID != j.ID || p.Instrument != r.Instrument || p.System != r.System || p.Principal != "spirit" ||
			!e.ID(p.Payee) || p.Destination != r.Payees[p.Payee] || !e.Digest(p.Destination) || !e.Digest(p.Invoice) ||
			!e.Digest(p.Clear) || p.Cents <= 0 || p.Cents > r.Limit || p.Held || p.Expires <= 0 || p.Expires > e.Max {
			return nil, e.Denied
		}
		if j.Op == "trust_payment_history" {
			return replay(j, p, events)
		}
		if p.Expires <= j.Clock().Unix() {
			return nil, e.Denied
		}
		return j.Do("3.6", "direction", "usd_cent", p.Cents, []string{"member", "spirit", "review"}, func(id string) (any, error) {
			if j.Clock().Unix() >= p.Expires {
				return nil, e.Denied
			}
			return j.Draft(id, r.Recipient)
		})
	}
	return nil, e.Denied
}

type Direction struct {
	ID string `json:"id"`

	Instrument  string `json:"instrument"`
	System      string `json:"system"`
	Principal   string `json:"principal"`
	Payee       string `json:"payee"`
	Destination string `json:"destination"`
	Invoice     string `json:"invoice"`
	Clear       string `json:"clearance"`
	Cents       int64  `json:"cents"`
	Expires     int64  `json:"expires"`
	Held        bool   `json:"held"`
}

// Signed observations survive withdrawal. Neither an initial direction nor
// the trustee's statement of submission proves payment.
func replay(j e.Job, p Direction, events []e.Letter) (any, error) {
	head, err := jcs.Hash(p)
	if err != nil {
		return nil, e.Denied
	}
	status, at, stopped := "draft", int64(1), false
	seen := map[string]bool{}
	for _, l := range events {
		if seen[l.Record] {
			return nil, e.Denied
		}
		seen[l.Record] = true
		var role string
		switch l.Kind {
		case "hold", "withdraw":
			if stopped {
				return nil, e.Denied
			}
			role, stopped = "spirit", true
		case "issue":
			if stopped || status != "draft" || l.At >= p.Expires {
				return nil, e.Denied
			}
			status, role = "issued", "spirit"
		case "accept", "submit":
			if stopped || l.At >= p.Expires {
				return nil, e.Denied
			}
			if l.Kind == "accept" && status == "issued" {
				status, role = "accepted", "trustee"
			} else if l.Kind == "submit" && status == "accepted" {
				status, role = "uncertain", "trustee_system"
			} else {
				return nil, e.Denied
			}
		case "confirm":
			if status != "uncertain" {
				return nil, e.Denied
			}
			status, role = "settled", "settlement"
		case "receive":
			if status != "settled" {
				return nil, e.Denied
			}
			status, role = "received", "recipient"
		default:
			return nil, e.Denied
		}
		head, err = j.Advance("trust-payment", head, role, at, l)
		if err != nil {
			return nil, err
		}
		at = l.At
	}
	return map[string]any{"status": status, "stopped": stopped, "head": head, "expired": j.Clock().Unix() >= p.Expires}, nil
}
