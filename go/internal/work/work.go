// Package work verifies private commissions and externally witnessed steps.
// It prepares encrypted drafts. It has no authority to deliver or accept them.
package work

import (
	"encoding/json"
	"strings"

	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

type Route struct {
	Performer   string `json:"performer"`
	Recipient   string `json:"recipient"`
	Endpoint    string `json:"endpoint"`
	Limit       int64  `json:"limit_cents"`
	Appointment string `json:"appointment"`
}
type Order struct {
	Application    string `json:"application,omitempty"`
	Skill          string `json:"skill,omitempty"`
	ID             string `json:"id"`
	Principal      string `json:"principal"`
	Kind           string `json:"kind"`
	Performer      string `json:"performer"`
	Recipient      string `json:"recipient"`
	Appointment    string `json:"appointment"`
	Brief          string `json:"brief"`
	Terms          string `json:"terms"`
	Fee            int64  `json:"fee_cents"`
	Due            int64  `json:"due"`
	Scope          string `json:"access"`
	Exit           string `json:"exit"`
	Representation string `json:"representation,omitempty"`
	Filing         string `json:"filing,omitempty"`
}
type History struct {
	Order  Order      `json:"order"`
	Events []e.Letter `json:"events"`
}

type Result struct {
	Status     string `json:"status"`
	Head       string `json:"head"`
	Completed  string `json:"completed,omitempty"`
	Acceptance string `json:"acceptance,omitempty"`
	Invoice    string `json:"invoice,omitempty"`
	Closed     bool   `json:"access_closed"`
	Stopped    bool   `json:"stopped"`
	Late       bool   `json:"late"`
}

func Text(s string) bool {
	return strings.TrimSpace(s) != "" && len(s) <= 32768 && !strings.ContainsAny(s, "\x00\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
}
func check(o *e.Office, p Order) (Route, string, error) {
	var route Route
	cap := map[string]string{"identity": "6.8", "notices": "6.8", "advice": "7.3", "contract": "7.4",
		"lawyer": "7.5", "accountant": "7.5", "assent": "8.2", "return": "8.4", "court": "8.6", "regulator": "8.6"}[p.Kind]
	if cap == "" || e.Decode(o.Routes[p.Kind], &route) != nil || p.Principal != o.Company || !e.ID(p.ID) || !e.ID(p.Performer) ||
		p.Performer != route.Performer || p.Recipient != route.Endpoint || !Text(p.Recipient) || !e.Digest(p.Terms) ||
		!e.Digest(p.Appointment) || p.Appointment != route.Appointment || !Text(p.Brief) || !Text(p.Exit) ||
		p.Fee < 0 || p.Fee > route.Limit || route.Limit > e.Max || p.Due <= 0 || p.Due > e.Max {
		return route, "", e.Denied
	}
	// A professional proposal, a specific engagement and an authorized
	// representation are separate evidence. Keep unsettled court authority off.
	access := map[string]string{"contract": "brief", "advice": "brief", "identity": "identity_only", "notices": "forward_only",
		"lawyer": "proposal_only", "accountant": "proposal_only", "assent": "exact_text", "court": "transmit_only",
		"regulator": "transmit_only", "return": "transmit_only"}
	if p.Scope != access[p.Kind] || (cap == "8.4" || cap == "8.6") && p.Fee != 0 {
		return route, "", e.Denied
	}
	filing := cap == "8.4" || cap == "8.6"
	if filing != (p.Filing != "") || filing && !e.Digest(p.Filing) || (filing || cap == "8.2") != (p.Representation != "") ||
		p.Representation != "" && !e.Digest(p.Representation) || p.Kind == "return" && p.Principal != "creator" {
		return route, "", e.Denied
	}
	return route, cap, nil
}

// Replay reports what signed evidence establishes. A later stop never erases
// work, an open invoice or a prior uncertain attempt.
func Replay(o *e.Office, h History) (Result, error) {
	p := h.Order
	route, _, err := check(o, p)
	if err != nil {
		return Result{}, err
	}
	head, err := jcs.Hash(p)
	if err != nil {
		return Result{}, err
	}
	state := Result{Status: "draft", Head: head, Closed: true}
	last := int64(1)
	proposal := p.Kind == "lawyer" || p.Kind == "accountant"
	filing := p.Kind == "court" || p.Kind == "regulator" || p.Kind == "return"
	countersign := proposal || filing || p.Kind == "assent"
	for _, l := range h.Events {
		role := ""
		switch l.Kind {
		case "proposal":
			if !proposal && !filing || state.Status != "draft" || state.Stopped || l.At >= p.Due {
				return Result{}, e.Denied
			}
			role, state.Status = "professional", "reviewed"
		case "offer":
			required := "draft"
			if proposal || filing {
				required = "reviewed"
			}
			if state.Status != required || state.Stopped || l.At >= p.Due || !match(o, route, p, l.At, "") {
				return Result{}, e.Denied
			}
			role, state.Status = "authority", "offered"
		case "accept", "decline":
			if state.Status != "offered" || state.Stopped || l.At >= p.Due {
				return Result{}, e.Denied
			}
			role = "performer"
			if l.Kind == "accept" {
				state.Status = "accepted"
				state.Closed = false
			} else {
				state.Status = "declined"
			}
		case "attempt":
			if state.Status != "accepted" || state.Closed || state.Stopped || l.At >= p.Due {
				return Result{}, e.Denied
			}
			role, state.Status = "performer", "uncertain"
		case "deliver":
			if state.Status != "uncertain" {
				return Result{}, e.Denied
			}
			role, state.Status, state.Completed = "performer", "delivered", l.Record
			state.Late = l.At > p.Due
		case "counterparty":
			if !countersign || state.Status != "delivered" {
				return Result{}, e.Denied
			}
			role, state.Status = "recipient", "acknowledged"
			state.Late = state.Late || l.At > p.Due
		case "witness":
			expected := "delivered"
			if countersign {
				expected = "acknowledged"
			}
			if state.Status != expected {
				return Result{}, e.Denied
			}
			role, state.Status = "witness", "witnessed"
		case "revise":
			if state.Status != "witnessed" || p.Kind != "contract" || state.Closed || state.Stopped || l.At >= p.Due {
				return Result{}, e.Denied
			}
			role, state.Status, state.Completed = "acceptance", "accepted", ""
		case "approve":
			if state.Status != "witnessed" {
				return Result{}, e.Denied
			}
			role, state.Status, state.Acceptance = "acceptance", "approved", l.Record
		case "invoice":
			if state.Status != "approved" || p.Fee <= 0 {
				return Result{}, e.Denied
			}
			role, state.Status, state.Invoice = "performer", "invoiced", l.Record
		case "paid":
			if state.Status != "invoiced" {
				return Result{}, e.Denied
			}
			role, state.Status = "settlement", "paid"
		case "withdraw":
			if state.Stopped {
				return Result{}, e.Denied
			}
			role, state.Stopped = "authority", true
		case "exit":
			if state.Closed || !state.Stopped && state.Status == "accepted" {
				return Result{}, e.Denied
			}
			role, state.Closed = "witness", true
		default:
			return Result{}, e.Denied
		}
		state.Head, err = o.Advance("work", state.Head, role, last, l)
		if err != nil {
			return Result{}, err
		}
		last = l.At
	}
	return state, nil
}
func Handle(j e.Job) (any, error) {
	switch j.Op {
	case "tax_fixture", "tax_fixture_draft":
		return tax(j)
	case "work_search":
		return find(j)
	case "annual_instruction", "annual_complete":
		return annual(j)
	case "work_history":
		var h History
		if e.Decode(j.Body, &h) != nil || h.Order.ID != j.ID || len(j.Proofs) > 0 {
			return nil, e.Denied
		}
		return Replay(j.Office, h)
	case "work_draft":
		var p Order
		if e.Decode(j.Body, &p) != nil || p.ID != j.ID || p.Due <= j.Clock().Unix() {
			return nil, e.Denied
		}
		route, cap, err := check(j.Office, p)
		if err != nil || !match(j.Office, route, p, j.Clock().Unix(), "") {
			return nil, e.Denied
		}
		roles := []string{"authority", "review"}
		switch cap {
		case "8.6":
			return nil, e.Denied // undecided. Evidence replay remains available.
		case "7.5", "8.4":
			roles = append(roles, "professional")
		case "8.2":
			roles = append(roles, "representation")
		}
		unit := ""
		if p.Fee > 0 {
			unit = "usd_cent"
		}
		return j.Do(cap, "prepare", unit, p.Fee, roles, func(id string) (any, error) {
			if j.Clock().Unix() >= p.Due || !match(j.Office, route, p, j.Clock().Unix(), "") {
				return nil, e.Denied
			}
			return j.Draft(id, route.Recipient)
		})
	default:
		return nil, e.Denied
	}
}

func Obligation(o *e.Office, raw json.RawMessage, id, payee, terms, invoice, destination string, micro int64) bool {
	var h History
	if e.Decode(raw, &h) != nil || h.Order.ID != id || h.Order.Kind != "contract" || h.Order.Performer != payee ||
		h.Order.Terms != terms || micro <= 0 || micro%10000 != 0 || h.Order.Fee != micro/10000 {
		return false
	}
	route, _, err := check(o, h.Order)
	if err != nil || destination == "" || !match(o, route, h.Order, 0, destination) {
		return false
	}
	s, err := Replay(o, h)
	return err == nil && s.Status == "invoiced" && s.Invoice == invoice && s.Closed && e.Digest(s.Completed) && e.Digest(s.Acceptance)
}
