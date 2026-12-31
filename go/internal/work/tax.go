package work

import (
	"strconv"
	"time"

	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

// Offline synthetic hosted-W-9 and federal 1099-NEC exercise. A letter's
// record is the digest of the reviewed provider document, never the form,
// URL, mailbox or taxpayer number. There is deliberately no provider client.
type TaxSubject struct {
	Fixture   bool   `json:"fixture_only"`
	Company   string `json:"company"`
	Business  string `json:"business_sha256"`
	Recipient string `json:"recipient_sha256"`
	Performer string `json:"performer"`
	Year      int    `json:"year"`
}
type NEC struct {
	W9             string    `json:"w9_head"`
	RecipientMatch string    `json:"recipient_match"`
	Review         string    `json:"annual_review"`
	Paid           []History `json:"paid"`
	Additional     int64     `json:"other_cents"`
	Total          int64     `json:"box_one_cents"`
	Fee            int64     `json:"fee_cap_cents"`
}
type TaxPacket struct {
	Subject TaxSubject `json:"subject"`
	W9      []e.Letter `json:"w9"`
	NEC     *NEC       `json:"nec,omitempty"`
	Filing  []e.Letter `json:"filing"`
}

func tax(j e.Job) (any, error) {
	var r struct {
		Subject  TaxSubject `json:"subject"`
		Preparer string     `json:"preparer"`
		Limit    int64      `json:"max_fee_cents"`
	}
	var p TaxPacket
	if e.Decode(j.Routes["tax_fixture"], &r) != nil || e.Decode(j.Body, &p) != nil || r.Subject != p.Subject ||
		r.Limit < 1 || r.Limit > e.Max {
		return nil, e.Denied
	}
	s := p.Subject
	if !s.Fixture || s.Company != j.Company || !e.ID(s.Performer) || !e.Digest(s.Recipient) || !e.Digest(s.Business) || s.Recipient == s.Business ||
		(s.Year != 2025 && s.Year != 2026) || j.ID != strconv.Itoa(s.Year)+"_"+s.Performer {
		return nil, e.Denied
	}
	head, err := jcs.Hash(s)
	if err != nil {
		return nil, e.Denied
	}
	at := int64(1)
	status := "unrequested"
	used := map[string]bool{}
	// Each new decision includes the previous reviewed document and all
	// preceding provider responses, including an uncertain prior transmission.
	follow := func(domain string, letters []e.Letter, steps [][2]string) error {
		if len(letters) > len(steps) {
			return e.Denied
		}
		for i, l := range letters {
			role, kind := steps[i][0], steps[i][1]
			if l.Kind != kind && !(kind == "accepted" && l.Kind == "rejected") || used[l.Record] {
				return e.Denied
			}
			used[l.Record] = true
			head, err = j.Advance(domain, head, role, at, l)
			if err != nil {
				return err
			}
			at, status = l.At, l.Kind
		}
		return nil
	}
	if follow("tax-w9-fixture", p.W9, [][2]string{{"authority", "request"}, {"tax_service", "url_generated"}, {"tax_service", "completed"}}) != nil {
		return nil, e.Denied
	}
	if n := p.NEC; n != nil {
		if status != "completed" || n.W9 != head || !e.Digest(n.RecipientMatch) || !e.Digest(n.Review) || n.RecipientMatch == n.Review ||
			len(n.Paid) == 0 || len(n.Paid) > 64 || n.Additional < 0 || n.Total <= 0 || n.Total > 100_000_000_000 || n.Fee <= 0 || n.Fee > r.Limit {
			return nil, e.Denied
		}
		previous := ""
		remaining := n.Total
		for _, h := range n.Paid {
			order := h.Order
			state, err := Replay(j.Office, h)
			if err != nil || order.Kind != "contract" || order.Performer != s.Performer || order.ID <= previous ||
				state.Status != "paid" || !state.Closed || order.Fee > remaining || used[state.Invoice] {
				return nil, e.Denied
			}
			used[state.Invoice] = true
			previous = order.ID
			remaining -= order.Fee
			for _, l := range h.Events {
				if l.Kind == "paid" {
					if time.Unix(l.At, 0).UTC().Year() != s.Year || used[l.Record] {
						return nil, e.Denied
					}
					used[l.Record] = true
					at = max(at, l.At)
				}
			}
		}
		if remaining != n.Additional {
			return nil, e.Denied
		}
		head, err = jcs.Hash(n)
		if err != nil || follow("tax-nec-fixture", p.Filing, [][2]string{
			{"professional", "prepared"}, {"tax_service", "created"}, {"review", "approved"},
			{"recipient", "copy"}, {"authority", "release"}, {"tax_service", "transmitted"}, {"tax_service", "accepted"},
		}) != nil {
			return nil, e.Denied
		}
	} else if len(p.Filing) != 0 {
		return nil, e.Denied
	}
	if j.Op == "tax_fixture_draft" {
		if p.NEC == nil || status != "prepared" {
			return nil, e.Denied
		}
		return j.Do("3.7", "tax_fixture_draft", "usd_cent", p.NEC.Fee, []string{"authority", "review", "professional"}, func(id string) (any, error) {
			return j.Draft(id, r.Preparer)
		})
	}
	if len(j.Proofs) > 0 {
		return nil, e.Denied
	}
	return map[string]any{"fixture_only": true, "stage": status, "head": head, "filed_by_office": false}, nil
}
