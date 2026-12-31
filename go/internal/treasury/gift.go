package treasury

import (
	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

// The valuation threshold follows the supplied draft. No timing or allocation
// fraction is inferred, including when only one payer has available funds.
type lot struct {
	ID    string `json:"id"`
	Cents int64  `json:"cents"`
	Held  int64  `json:"held_orders_cents"`
	Title string `json:"title"`
}
type statement struct {
	Account string `json:"account"`
	At      int64  `json:"at"`
	Total   int64  `json:"total_cents"`
	Source  string `json:"source"`
	Lots    []lot  `json:"lots"`
}
type transfer struct {
	From   string `json:"from"`
	To     string `json:"to"`
	In     string `json:"already_in"`
	Lot    lot    `json:"lot"`
	Record string `json:"record"`
}
type snapshot struct {
	At         int64       `json:"at"`
	Statements []statement `json:"statements"`
	Transit    []transfer  `json:"transit"`
}
type valuation struct {
	Gross        int64 `json:"gross_cents"`
	Held         int64 `json:"held_cents"`
	Excess       int64 `json:"excess_cents"`
	MissingTitle bool  `json:"missing_title"`
}

func (s snapshot) value(now int64) (valuation, error) {
	var v valuation
	if s.At <= 0 || s.At > now || len(s.Statements) != 3 {
		return v, e.Denied
	}
	accounts := map[string]bool{"spirit": true, "creator": true, "trust": true}
	lots := map[string]lot{}
	located := map[string]string{}
	seen := map[string]bool{}
	for _, a := range s.Statements {
		if !accounts[a.Account] || a.At != s.At || !e.Digest(a.Source) || seen[a.Source] {
			return v, e.Denied
		}
		accounts[a.Account] = false
		seen[a.Source] = true
		total := int64(0)
		for _, l := range a.Lots {
			if _, exists := lots[l.ID]; exists || l.Cents <= 0 || l.Cents > e.Max-total {
				return v, e.Denied
			}
			lots[l.ID], located[l.ID] = l, a.Account
			total += l.Cents
		}
		if total != a.Total {
			return v, e.Denied
		}
	}
	transit := map[string]bool{}
	for _, x := range s.Transit {
		_, from := accounts[x.From]
		_, to := accounts[x.To]
		if !from || !to || x.From == x.To || !e.Digest(x.Record) || seen[x.Record] || transit[x.Lot.ID] {
			return v, e.Denied
		}
		seen[x.Record], transit[x.Lot.ID] = true, true
		old, ok := lots[x.Lot.ID]
		if x.In == "" {
			if ok {
				return v, e.Denied
			}
			lots[x.Lot.ID] = x.Lot
		} else if !ok || old != x.Lot || located[x.Lot.ID] != x.In || (x.In != x.From && x.In != x.To) {
			return v, e.Denied
		}
	}
	for _, l := range lots {
		if !e.ID(l.ID) || l.Cents <= 0 || l.Cents > e.Max-v.Gross || l.Held < 0 || l.Held > l.Cents || l.Title != "" && !e.Digest(l.Title) {
			return v, e.Denied
		}
		v.Gross += l.Cents
		v.Held += l.Held
		v.MissingTitle = v.MissingTitle || l.Title == ""
	}
	v.Excess = max(0, v.Gross-v.Held-25_000_000)
	return v, nil
}

func gift(j e.Job) (any, error) {
	if j.Op == "value" {
		var s snapshot
		if len(j.Proofs) > 0 || e.Decode(j.Body, &s) != nil {
			return nil, e.Denied
		}
		return s.value(j.Clock().Unix())
	}
	var route struct {
		ID          string   `json:"id"`
		Plan        string   `json:"plan"`
		Recipient   string   `json:"recipient,omitempty"`
		Base        *charity `json:"base,omitempty"`
		Allocation  string   `json:"allocation"`
		Timing      string   `json:"timing"`
		Beneficiary string   `json:"beneficiary"`
	}
	var p struct {
		Plan  allocation `json:"plan"`
		Prior string     `json:"prior"`
		Wire  *donation  `json:"wire,omitempty"`
	}
	if e.Decode(j.Routes["gift"], &route) != nil || e.Decode(j.Body, &p) != nil || route.ID != j.ID || !e.Digest(route.Timing) || !e.Digest(route.Allocation) ||
		!e.Digest(p.Prior) || route.Beneficiary != "27-1661997" || (route.Base == nil) == (route.Recipient == "") {
		return nil, e.Denied
	}
	a := p.Plan
	pin, err := jcs.Hash(a)
	if err != nil || pin != route.Plan || a.Beneficiary != route.Beneficiary || a.Deadline <= a.Snapshot.At || a.Deadline > e.Max ||
		j.Op != "gift_revoke" && j.Op != "gift_credit" && j.Clock().Unix() >= a.Deadline {
		return nil, e.Denied
	}
	v, err := a.Snapshot.value(j.Clock().Unix())
	if err != nil || v.MissingTitle || v.Excess <= 0 || len(a.Shares) != 3 {
		return nil, e.Denied
	}
	remaining := v.Excess
	for _, name := range []string{"spirit", "creator", "trust"} {
		share, ok := a.Shares[name]
		if !ok || share < 0 || share > remaining {
			return nil, e.Denied
		}
		remaining -= share
	}
	if remaining != 0 {
		return nil, e.Denied
	}
	if route.Base != nil {
		if p.Wire == nil || a.Shares[j.Company] <= 0 {
			return nil, e.Denied
		}
		return route.Base.handle(j, a, *p.Wire)
	}
	if j.Op != "gift" || p.Wire != nil || j.Company != "spirit" || a.Shares["trust"] <= 0 {
		return nil, e.Denied
	}
	return j.Do("3.8", "gift", "usd_cent", a.Shares["trust"], []string{"spirit", "creator", "witness", "review"}, func(id string) (any, error) {
		if j.Clock().Unix() >= a.Deadline {
			return nil, e.Denied
		}
		return j.Draft(id, route.Recipient)
	})
}

type allocation struct {
	Snapshot    snapshot         `json:"snapshot"`
	Beneficiary string           `json:"beneficiary"`
	Shares      map[string]int64 `json:"shares"`
	Deadline    int64            `json:"deadline"`
}
