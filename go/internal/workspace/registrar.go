package workspace

import (
	"net/url"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/action"
)

// Separate prepaid registrar. Query credentials never enter diagnostics.
func (s *session) registrar(token, operation string, fields map[string]string) (object, error) {
	q := url.Values{"key": {token}, "version": {"1"}, "type": {"json"}}
	for k, v := range fields {
		q.Set(k, v)
	}
	r, e := s.json("GET", "https://www.namesilo.com/api/"+operation+"?"+q.Encode(), "", nil)
	result := obj(r["reply"])
	if e != nil || obj(r["request"])["operation"] != operation || result["code"] != "300" && result["code"] != float64(300) {
		return nil, uncertain
	}
	return result, nil
}

type domainOrder struct {
	Domain  string `json:"domain"`
	Prior   string `json:"prior_expiry,omitempty"`
	Price   int64  `json:"price_cents,omitempty"`
	Renewal int64  `json:"renewal_cents,omitempty"`
	Prepaid string `json:"prepaid_only_sha256"`
}

func projectDomain(d string) bool {
	return host(d) && strings.Count(d, ".") == 1 && (strings.HasSuffix(d, ".com") || strings.HasSuffix(d, ".net"))
}
func active(info object, d string) bool {
	return (info["domain"] == nil || info["domain"] == d) && info["status"] == "Active" && (info["auto_renew"] == "No" || info["auto_renew"] == false || info["auto_renew"] == float64(0))
}
func registrarPlan(j job, p action.Plan) (action.Plan, execute, error) {
	var x domainOrder
	if parse(j.Args, &x) != nil || j.Credential == "" || !projectDomain(x.Domain) || !digest.MatchString(x.Prepaid) {
		return p, nil, invalid
	}
	quote := j.Operation == "prepaid-quote"
	renew := x.Prior != ""
	if renew {
		if _, e := time.Parse("2006-01-02", x.Prior); e != nil {
			return p, nil, invalid
		}
	}
	p.Capability = "4.5"
	if quote {
		if x.Price != 0 || x.Renewal != 0 || j.Maximum != 0 {
			return p, nil, invalid
		}
	} else {
		if renew != (j.Operation == "prepaid-renew") || x.Price <= 0 || x.Price > j.Maximum || x.Renewal <= 0 || x.Renewal >= 1<<53 {
			return p, nil, invalid
		}
		p.Key = hash("domain/" + x.Domain)
		if renew {
			p.Key = hash("renew/" + x.Domain + "/" + x.Prior)
		}
	}
	return p, func(s *session) (any, error) {
		_, tld, _ := strings.Cut(x.Domain, ".")
		priceList, e := s.registrar(s.secret, "getPrices", nil)
		renewal := cents(obj(priceList[tld])["renew"])
		if e != nil || renewal <= 0 {
			return nil, uncertain
		}
		price := renewal
		op := "renewDomain"
		fields := map[string]string{"domain": x.Domain, "years": "1"}
		if renew {
			info, e := s.registrar(s.secret, "getDomainInfo", map[string]string{"domain": x.Domain})
			if e != nil || !active(info, x.Domain) || info["expires"] != x.Prior {
				return nil, uncertain
			}
		} else {
			offers, e := s.registrar(s.secret, "checkRegisterAvailability", map[string]string{"domains": x.Domain})
			rows := array(offers["available"])
			if e != nil || len(rows) != 1 {
				return nil, uncertain
			}
			item := obj(rows[0])
			price = cents(item["price"])
			if item["domain"] != x.Domain || item["premium"] != float64(0) || item["duration"] != float64(1) || price <= 0 {
				return nil, uncertain
			}
			op = "registerDomain"
			fields["auto_renew"] = "0"
			fields["private"] = "1"
			fields["allow_premium"] = "0"
		}
		if quote {
			return object{"domain": x.Domain, "price_cents": price, "renewal_cents": renewal, "prior_expiry": x.Prior}, nil
		}
		if x.Price != price || x.Renewal != renewal {
			return nil, uncertain
		}
		funds, e := s.registrar(s.secret, "getAccountBalance", nil)
		available := cents(funds["balance"])
		if e != nil || available < price || available > j.Maximum {
			return nil, uncertain
		}
		r, e := s.registrar(s.secret, op, fields)
		if e != nil || r["domain"] != x.Domain || cents(r["order_amount"]) != price {
			return nil, uncertain
		}
		info, e := s.registrar(s.secret, "getDomainInfo", map[string]string{"domain": x.Domain})
		expiry, err := time.Parse("2006-01-02", str(info["expires"]))
		previous, _ := time.Parse("2006-01-02", x.Prior)
		if !renew {
			previous = time.Now().UTC().Truncate(24 * time.Hour)
		}
		if e != nil || err != nil || !active(info, x.Domain) || expiry != previous.AddDate(1, 0, 0) {
			return nil, uncertain
		}
		return object{"id": s.id, "order_sha256": fingerprint(r), "amount_cents": price, "expiry": info["expires"]}, nil
	}, nil
}
