package workspace

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/action"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

const cfAPI = "https://api.cloudflare.com/client/v4/"

func (s *session) account() string { return "accounts/" + s.Account }
func (s *session) cf(method, path string, data any) (any, error) {
	r, e := s.json(method, cfAPI+path, s.secret, data)
	if e != nil || r["success"] != true || r["result"] == nil || len(array(r["errors"])) != 0 {
		return nil, uncertain
	}
	return r["result"], nil
}

// Check the installed token identity and active state. The reviewer pins the
// complete policy, eligible resources and off-platform obligations separately.
func (s *session) verified(id string) bool {
	r, e := s.cf("GET", s.account()+"/tokens/verify", nil)
	return e == nil && obj(r)["id"] == id && obj(r)["status"] == "active"
}
func (s *session) zone(id, name string) bool {
	r, e := s.cf("GET", "zones/"+id, nil)
	return e == nil && obj(r)["id"] == id && obj(r)["name"] == name && obj(obj(r)["account"])["id"] == s.Account
}

var decimal = regexp.MustCompile(`^(0|[1-9][0-9]{0,10})(\.[0-9]{1,2})?$`)

func cents(v any) int64 {
	s := str(v)
	if n, ok := v.(float64); ok {
		s = strconv.FormatFloat(n, 'f', -1, 64)
	}
	if !decimal.MatchString(s) {
		return -1
	}
	whole, frac, _ := strings.Cut(s, ".")
	n, _ := strconv.ParseInt(whole+(frac + "00")[:2], 10, 64)
	return n
}

type purchase struct {
	Token        string `json:"token_id"`
	Plan         string `json:"rate_plan,omitempty"`
	Frequency    string `json:"frequency,omitempty"`
	Subscription string `json:"subscription,omitempty"`
	Zone         string `json:"zone,omitempty"`
	Domain       string `json:"domain,omitempty"`
	Price        int64  `json:"price_cents,omitempty"`
	Renewal      int64  `json:"renewal_cents,omitempty"`
	Contract     string `json:"finite_ceiling_sha256,omitempty"`
}

func sitePlan(j job, p action.Plan) (action.Plan, execute, error) {
	var x purchase
	buy := j.Operation == "subscribe" || j.Operation == "buy"
	switch j.Operation {
	case "subscribe", "cancel", "search", "quote", "buy", "registration":
	default:
		return projectPlan(j, p)
	}
	if parse(j.Args, &x) != nil || !opaque.MatchString(x.Token) || buy != (j.Maximum > 0) {
		return p, nil, invalid
	}
	if buy {
		if !digest.MatchString(x.Contract) || x.Price < 1 || x.Price > j.Maximum {
			return p, nil, invalid
		}
	} else if x.Price != 0 || x.Contract != "" || x.Renewal != 0 {
		return p, nil, invalid
	}
	if j.Operation == "subscribe" || j.Operation == "cancel" {
		if !opaque.MatchString(x.Plan) || x.Domain != "" || x.Zone != "" || x.Renewal != 0 {
			return p, nil, invalid
		}
		if buy {
			if x.Subscription != "" || (x.Frequency != "monthly" && x.Frequency != "yearly") {
				return p, nil, invalid
			}
			p.Key = hash("subscription/" + j.Account + "/" + x.Plan)
		} else if !opaque.MatchString(x.Subscription) || x.Frequency != "" {
			return p, nil, invalid
		}
		if !buy {
			p.Key = hash("cancel/" + j.Account + "/" + x.Subscription)
		}
		p.Capability = "4.4"
	} else {
		if !host(x.Domain) || strings.Count(x.Domain, ".") != 1 || x.Plan != "" || x.Frequency != "" || x.Subscription != "" || !opaque.MatchString(x.Zone) {
			return p, nil, invalid
		}
		if buy {
			if x.Renewal < 1 || x.Renewal >= 1<<53 {
				return p, nil, invalid
			}
			p.Key = hash("domain/" + x.Domain)
		}
		p.Capability = "4.5"
	}
	return p, func(s *session) (any, error) {
		if !s.verified(x.Token) {
			return nil, uncertain
		}
		if x.Plan != "" {
			return s.subscribe(x)
		}
		if !s.zone(x.Zone, x.Domain) {
			return nil, uncertain
		}
		return s.domain(x)
	}, nil
}

// Subscription and registration IDs are NOT billing history row IDs.
// Without independently identifiable billing evidence the reservation
// stays open, even if the provider said that provisioning succeeded.
func (s *session) bill(r object, amount int64) (any, error) {
	row := str(r["billing_history_id"])
	if row == "" || len(row) > 512 || amount <= 0 || amount > s.Maximum {
		return nil, uncertain
	}
	return object{"id": s.id, "account_sha256": s.sitesPin, "billing_id_sha256": hash(row), "amount_cents": amount}, nil
}
func (s *session) subscribe(x purchase) (any, error) {
	path := s.account() + "/subscriptions"
	list, e := s.cf("GET", path, nil)
	if e != nil || array(list) == nil {
		return nil, uncertain
	}
	found := false
	for _, row := range array(list) {
		plan := str(obj(obj(row)["rate_plan"])["id"])
		if plan == "" {
			return nil, uncertain
		}
		if plan == x.Plan {
			if found || x.Subscription == "" || obj(row)["id"] != x.Subscription {
				return nil, uncertain
			}
			found = true
		}
	}
	if x.Subscription != "" {
		if !found {
			return nil, uncertain
		}
		r, e := s.cf("DELETE", path+"/"+x.Subscription, nil)
		if e != nil || obj(r)["id"] != x.Subscription {
			return nil, uncertain
		}
		return object{"cancel_ack_sha256": hash(x.Subscription)}, nil
	}
	v, e := s.cf("POST", path, object{"rate_plan": object{"id": x.Plan, "currency": "USD"}, "frequency": x.Frequency})
	r := obj(v)
	_, date := time.Parse(time.RFC3339, str(r["current_period_end"]))
	if e != nil || date != nil || !opaque.MatchString(str(r["id"])) || obj(r["rate_plan"])["id"] != x.Plan || r["currency"] != "USD" || r["state"] != "Paid" || r["frequency"] != x.Frequency || cents(r["price"]) != x.Price {
		return nil, uncertain
	}
	return s.bill(r, x.Price)
}
func (s *session) domain(x purchase) (any, error) {
	path := s.account() + "/registrar/"
	switch s.Operation {
	case "search":
		prefix, _, _ := strings.Cut(x.Domain, ".")
		v, e := s.cf("GET", path+"domain-search?q="+prefix+"&limit=10", nil)
		if e != nil || array(obj(v)["domains"]) == nil {
			return nil, uncertain
		}
		choices := []any{}
		for _, d := range array(obj(v)["domains"]) {
			n := str(obj(d)["name"])
			if host(n) && strings.HasPrefix(n, prefix+".") && len(choices) < 10 {
				choices = append(choices, object{"domain": n, "candidate": obj(d)["registrable"] == true})
			}
		}
		return object{"candidates": choices}, nil
	case "registration":
		v, e := s.cf("GET", path+"registrations/"+x.Domain, nil)
		r := obj(v)
		expiry, err := time.Parse(time.RFC3339, str(r["expires_at"]))
		if e != nil || r["domain_name"] != x.Domain || r["status"] != "active" || r["auto_renew"] != false || r["locked"] != true || r["privacy_mode"] != "redaction" || err != nil || !expiry.After(time.Now()) {
			return nil, uncertain
		}
		return object{"domain": x.Domain, "expires": expiry.Unix()}, nil
	}
	v, e := s.cf("POST", path+"domain-check", object{"domains": []string{x.Domain}})
	rows := array(obj(v)["domains"])
	if e != nil || len(rows) != 1 {
		return nil, uncertain
	}
	d := obj(rows[0])
	pricing := obj(d["pricing"])
	price, renew := cents(pricing["registration_cost"]), cents(pricing["renewal_cost"])
	if d["name"] != x.Domain || d["registrable"] != true || d["tier"] != "standard" || pricing["currency"] != "USD" || price <= 0 || renew <= 0 {
		return nil, uncertain
	}
	if s.Operation == "quote" {
		return object{"domain": x.Domain, "price_cents": price, "renewal_cents": renew}, nil
	}
	if price != x.Price || renew != x.Renewal {
		return nil, uncertain
	}
	v, e = s.cf("POST", path+"registrations", object{"domain_name": x.Domain, "years": 1, "auto_renew": false})
	r := obj(v)
	if e != nil || r["domain_name"] != x.Domain || r["status"] != "succeeded" || r["currency"] != "USD" || cents(r["price"]) != price {
		return nil, uncertain
	}
	return s.bill(r, price)
}

func fingerprint(v any) string   { h, _ := jcs.Hash(v); return h }
func args(v any) json.RawMessage { b, _ := json.Marshal(v); return b }
