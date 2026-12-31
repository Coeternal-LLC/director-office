package work

import (
	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"time"
)

// Each item is a reviewed occurrence, including the approved local offset.
// Calendar, payment, filing and recipient evidence have distinct issuers.
type Occurrence struct {
	Duty        string `json:"duty"`
	Client      string `json:"client"`
	Calendar    string `json:"calendar"`
	Due         string `json:"due"`
	Local       string `json:"deadline_local"`
	Deadline    int64  `json:"deadline"`
	Destination string `json:"destination"`
	Recipient   string `json:"recipient"`
	Limit       int64  `json:"limit_cents"`
}
type Annual struct {
	Occurrence  Occurrence `json:"occurrence"`
	Cents       int64      `json:"amount_cents"`
	Assessment  string     `json:"assessment"`
	Engagement  string     `json:"engagement"`
	Return      string     `json:"return,omitempty"`
	Clearance   string     `json:"clearance"`
	Instruction string     `json:"instruction,omitempty"`
	Payment     string     `json:"payment,omitempty"`
	Filing      *History   `json:"filing,omitempty"`
	Accepted    string     `json:"accepted,omitempty"`
	Posting     string     `json:"posting,omitempty"`
	PostedAt    int64      `json:"posted_at,omitempty"`
}

func annual(j e.Job) (any, error) {
	var p Annual
	var route Occurrence
	if e.Decode(j.Body, &p) != nil || e.Decode(j.Routes[j.ID], &route) != nil || p.Occurrence != route {
		return nil, e.Denied
	}
	expected, ok := map[string][3]string{
		"creator-delaware-llc-tax":         {"creator", "creator", "tax_posted"},
		"spirit-delaware-llc-tax":          {"spirit", "creator", "tax_posted"},
		"creator-form-1120":                {"creator", "creator", "return_accepted_balance_satisfied"},
		"creator-registered-agent-renewal": {"creator", "creator", "renewal_active"},
		"spirit-registered-agent-renewal":  {"spirit", "spirit", "renewal_active"},
	}[route.Duty]
	deadline, err := time.Parse(time.RFC3339, route.Local)
	if !ok || route.Client != expected[0] || j.Company != expected[1] || err != nil || deadline.Format(time.DateOnly) != route.Due ||
		deadline.Unix() != route.Deadline || route.Deadline <= 0 || j.ID != route.Duty+"_"+route.Due ||
		!e.Digest(route.Calendar) || !e.Digest(route.Destination) || p.Cents < 0 || p.Cents > route.Limit || route.Limit > e.Max ||
		!e.Digest(p.Assessment) || !e.Digest(p.Engagement) || !e.Digest(p.Clearance) {
		return nil, e.Denied
	}
	filing := route.Duty == "creator-form-1120"
	if filing && !Text(p.Return) || !filing && (p.Return != "" || p.Filing != nil) {
		return nil, e.Denied
	}
	roles := []string{"professional", "authority", "review"}
	if j.Op == "annual_instruction" {
		if p.Cents == 0 || p.Filing != nil || p.Accepted != "" || p.Posting != "" || p.PostedAt != 0 || p.Instruction != "" || p.Payment != "" || j.Clock().Unix() >= route.Deadline {
			return nil, e.Denied
		}
		return j.Do("8.4", j.Op, "usd_cent", p.Cents, roles, func(id string) (any, error) {
			if j.Clock().Unix() >= route.Deadline {
				return nil, e.Denied
			}
			return j.Draft(id, route.Recipient)
		})
	}
	if p.Cents > 0 {
		if !e.Digest(p.Instruction) || !e.Digest(p.Payment) || p.Instruction == p.Payment {
			return nil, e.Denied
		}
		roles = append(roles, "settlement")
	} else if p.Payment != "" || p.Instruction != "" {
		return nil, e.Denied
	}
	if p.Accepted != expected[2] || !e.Digest(p.Posting) || p.Posting == p.Payment || p.PostedAt <= 0 || p.PostedAt > route.Deadline || p.PostedAt > j.Clock().Unix() {
		return nil, e.Denied
	}
	if filing {
		if p.Filing == nil {
			return nil, e.Denied
		}
		order := p.Filing.Order
		state, err := Replay(j.Office, *p.Filing)
		if err != nil || order.Kind != "return" || order.ID != j.ID || order.Due != route.Deadline || order.Fee != 0 ||
			order.Filing != e.SHA([]byte(p.Return)) || state.Late || !state.Closed || state.Status != "approved" {
			return nil, e.Denied
		}
		for _, l := range p.Filing.Events {
			if l.Kind == "deliver" && l.At > p.PostedAt {
				return nil, e.Denied
			}
		}
	}
	roles = append(roles, "recipient")
	if route.Client != j.Company {
		roles = append(roles, "spirit")
	}
	return j.Do("8.4", j.Op, "", 0, roles, func(id string) (any, error) {
		proof, err := jcs.Hash(j.Request)
		if err != nil {
			return nil, e.Denied
		}
		return map[string]any{"status": "posting_verified", "calendar": route.Calendar, "client": route.Client, "duty": route.Duty, "due": route.Due, "proof_sha256": proof}, nil
	})
}
