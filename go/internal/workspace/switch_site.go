package workspace

import (
	"encoding/base64"
	"slices"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/action"
)

// Only a dedicated project domain. Never change the Office governance,
// custody or recovery domain. Independent review binds both inventories.
type siteMove struct {
	Account   string   `json:"sites_account"`
	Token     string   `json:"token_id"`
	Zone      string   `json:"zone"`
	Domain    string   `json:"domain"`
	Inventory string   `json:"other_records_sha256"`
	Vendor    string   `json:"vendor_ref"`
	Previous  []string `json:"previous"`
	Next      []string `json:"next"`
	Frozen    string   `json:"fenced_and_archived_sha256"`
	Record    string   `json:"mx_id,omitempty"`
	Receiving string   `json:"receiving_domain_id,omitempty"`
	EPP       string   `json:"transfer_ref,omitempty"`
	Expiry    string   `json:"expiry,omitempty"`
	Prepaid   string   `json:"prepaid_only_sha256,omitempty"`
}

func switchSite(j job, p action.Plan, w *broker) (action.Plan, execute, error) {
	var x siteMove
	after := strings.HasPrefix(j.Operation, "confirm-")
	mail := strings.HasSuffix(j.Operation, "-mail")
	if parse(j.Args, &x) != nil || !projectDomain(x.Domain) || hash(x.Account) != w.sitesPin || !opaque.MatchString(x.Token) || !opaque.MatchString(x.Zone) || j.Credential == "" || !digest.MatchString(x.Inventory) || !digest.MatchString(x.Frozen) || !w.pin(p, "vendor", x.Vendor) || len(x.Previous) != len(x.Next) || slices.Equal(x.Previous, x.Next) {
		return p, nil, invalid
	}
	for _, group := range [][]string{x.Previous, x.Next} {
		if !slices.IsSorted(group) {
			return p, nil, invalid
		}
		for i, n := range group {
			if !host(n) || i > 0 && n == group[i-1] {
				return p, nil, invalid
			}
		}
	}
	if mail {
		if j.Account != x.Account || j.Maximum != 0 || len(x.Next) != 1 || !opaque.MatchString(x.Record) || !uuid.MatchString(x.Receiving) || x.EPP != "" || x.Prepaid != "" {
			return p, nil, invalid
		}
	} else {
		if j.Account == x.Account || len(x.Next) != 2 || x.Record != "" || x.Receiving != "" || !digest.MatchString(x.Prepaid) {
			return p, nil, invalid
		}
		if _, e := time.Parse("2006-01-02", x.Expiry); e != nil {
			return p, nil, invalid
		}
		if after {
			if j.Maximum != 0 || x.EPP != "" {
				return p, nil, invalid
			}
		} else if j.Maximum < 1 || !w.pin(p, "transfer", x.EPP) || x.EPP == x.Vendor {
			return p, nil, invalid
		}
	}
	p.Capability = "10.5"
	p.Key = fingerprint([]any{j.Operation, x.Domain, x.Previous, x.Next})
	return p, func(s *session) (any, error) {
		clone := *s
		clone.job.Account = x.Account
		if !clone.verified(x.Token) {
			return nil, uncertain
		}
		zone := "zones/" + x.Zone
		value, e := clone.cf("GET", zone, nil)
		z := obj(value)
		if e != nil || z["id"] != x.Zone || obj(z["account"])["id"] != x.Account || z["name"] != x.Domain || z["type"] != "full" || z["paused"] != false {
			return nil, uncertain
		}
		records := zone + "/dns_records"
		full, e := s.json("GET", cfAPI+records+"?per_page=100&page=1", s.secret, nil)
		rows := array(full["result"])
		if e != nil || full["success"] != true || rows == nil || len(rows) > 100 || obj(full["result_info"])["total_count"] != float64(len(rows)) {
			return nil, uncertain
		}
		other := map[string]any{}
		var mx object
		for _, item := range rows {
			r := obj(item)
			id, name := str(r["id"]), str(r["name"])
			if !opaque.MatchString(id) || other[id] != nil || name != x.Domain && !strings.HasSuffix(name, "."+x.Domain) {
				return nil, uncertain
			}
			if mail && r["type"] == "MX" && name == "support."+x.Domain {
				if mx != nil || id != x.Record || r["priority"] != float64(10) {
					return nil, uncertain
				}
				mx = r
				continue
			}
			other[id] = item
		}
		if fingerprint(other) != x.Inventory {
			return nil, uncertain
		}
		target := x.Previous
		if after {
			target = x.Next
		}
		if mail {
			if z["status"] != "active" || mx["content"] != target[0] {
				return nil, uncertain
			}
			return s.mailMove(x, records, target[0], after)
		}
		if !sameNames(z["name_servers"], x.Next) || after && z["status"] != "active" || !after && z["status"] != "pending" || !s.dns(x.Domain, 43, nil) || !s.dns(x.Domain, 2, target) {
			return nil, uncertain
		}
		return s.domainMove(x, after)
	}, nil
}
func sameNames(v any, expected []string) bool {
	if len(array(v)) != len(expected) {
		return false
	}
	names := []string{}
	for _, h := range array(v) {
		names = append(names, str(h))
	}
	slices.Sort(names)
	return slices.Equal(names, expected)
}
func (s *session) dns(name string, kind int, want []string) bool {
	target := "https://dns.google/resolve?name=" + name + "&type=" + map[int]string{43: "DS", 2: "NS", 15: "MX"}[kind]
	r, e := s.json("GET", target, "", nil)
	if e != nil || r["Status"] != float64(0) || r["TC"] != false {
		return false
	}
	question := array(r["Question"])
	if len(question) != 1 || obj(question[0])["name"] != name+"." || obj(question[0])["type"] != float64(kind) || r["Answer"] != nil && array(r["Answer"]) == nil {
		return false
	}
	seen := []string{}
	for _, item := range array(r["Answer"]) {
		a := obj(item)
		if a["type"] != float64(kind) || a["name"] != name+"." {
			return false
		}
		seen = append(seen, strings.TrimSuffix(str(a["data"]), "."))
	}
	slices.Sort(seen)
	return slices.Equal(seen, want)
}
func (s *session) mailMove(x siteMove, path, target string, after bool) (any, error) {
	name := "support." + x.Domain
	r, e := s.json("GET", "https://api.resend.com/domains/"+x.Receiving, s.Secrets[x.Vendor], nil)
	if e != nil || r["object"] != "domain" || r["id"] != x.Receiving || r["name"] != name || obj(r["capabilities"])["receiving"] != "enabled" {
		return nil, uncertain
	}
	count := 0
	for _, item := range array(r["records"]) {
		rec := obj(item)
		if rec["type"] != "MX" || rec["record"] != "Receiving" {
			continue
		}
		if rec["value"] != x.Next[0] || rec["priority"] != float64(10) || after && rec["status"] != "verified" {
			return nil, uncertain
		}
		count++
	}
	if count != 1 || !s.dns(name, 15, []string{"10 " + target}) {
		return nil, uncertain
	}
	if after {
		if r["status"] != "verified" {
			return nil, uncertain
		}
		return object{"receiving_verified": true, "route_sha256": hash(target)}, nil
	}
	v, e := s.cf("PATCH", path+"/"+x.Record, object{"content": x.Next[0], "priority": 10})
	record := obj(v)
	if e != nil || record["type"] != "MX" || record["id"] != x.Record || record["name"] != name || record["priority"] != float64(10) || record["content"] != x.Next[0] {
		return nil, uncertain
	}
	return object{"request": s.id, "propagation": "unconfirmed"}, nil
}
func (s *session) domainMove(x siteMove, after bool) (any, error) {
	key := s.Secrets[x.Vendor]
	if after {
		info, e := s.registrar(key, "getDomainInfo", map[string]string{"domain": x.Domain})
		if e != nil || !active(info, x.Domain) || info["expires"] != x.Expiry {
			return nil, uncertain
		}
		return object{"registration_active": true, "nameservers_sha256": fingerprint(x.Next)}, nil
	}
	_, tld, _ := strings.Cut(x.Domain, ".")
	quote, e := s.registrar(key, "getPrices", nil)
	if e != nil || cents(obj(quote[tld])["transfer"]) != s.Maximum {
		return nil, uncertain
	}
	funds, e := s.registrar(key, "getAccountBalance", nil)
	if e != nil || cents(funds["balance"]) != s.Maximum {
		return nil, uncertain
	}
	auth := "base64:" + base64.StdEncoding.EncodeToString([]byte(s.Secrets[x.EPP]))
	r, e := s.registrar(key, "transferDomain", map[string]string{"domain": x.Domain, "auth": auth, "private": "1", "auto_renew": "0", "allow_premium": "0", "ns1": x.Next[0], "ns2": x.Next[1]})
	if e != nil || r["domain"] != x.Domain || cents(r["order_amount"]) != s.Maximum {
		return nil, uncertain
	}
	return object{"request": s.id, "amount_cents": s.Maximum, "propagation": "unconfirmed"}, nil
}
