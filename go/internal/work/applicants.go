package work

import (
	"slices"

	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/private"
	"github.com/Coeternal-LLC/director-office/go/internal/treasury/rail"
)

// An approved, private directory of applicants. A search discloses only
// matching opaque handles and application digests. No remote recruitment.
type Applicant struct {
	ID        string   `json:"id"`
	Identity  string   `json:"identity_check"`
	Recipient string   `json:"recipient"`
	Terms     string   `json:"terms"`
	Address   string   `json:"payment_address"`
	Skills    []string `json:"skills"`
	Expires   int64    `json:"expires"`
}
type Application struct {
	Person    Applicant `json:"applicant"`
	Signature string    `json:"signature"`
}

func directory(o *e.Office) ([]Applicant, error) {
	var list []Application
	if e.Decode(o.Routes["applications"], &list) != nil || len(list) == 0 || len(list) > 256 {
		return nil, e.Denied
	}
	seen := map[string]bool{}
	out := make([]Applicant, 0, len(list))
	for _, item := range list {
		p := item.Person
		if !e.ID(p.ID) || !e.Digest(p.Identity) || !e.Digest(p.Terms) || p.Expires <= 0 || p.Expires > e.Max || len(p.Skills) == 0 || len(p.Skills) > 32 {
			return nil, e.Denied
		}
		for _, key := range []string{p.ID, p.Identity, p.Recipient, p.Address} {
			if seen[key] {
				return nil, e.Denied
			}
			seen[key] = true
		}
		for i, s := range p.Skills {
			if !e.ID(s) || slices.Contains(p.Skills[:i], s) {
				return nil, e.Denied
			}
		}
		_, names, err := private.ParseRecipients(p.Recipient)
		if err != nil || len(names) != 1 || names[0] != p.Recipient {
			return nil, e.Denied
		}
		statement := map[string]any{"company": o.Company, "project": o.Project, "account": o.Account, "applicant": p}
		if _, err := rail.Address(p.Address); err != nil || o.Verify("applicant_"+p.ID, "application", statement, item.Signature) != nil {
			return nil, e.Denied
		}
		out = append(out, p)
	}
	return out, nil
}
func find(j e.Job) (any, error) {
	var q struct {
		Skill string `json:"skill"`
	}
	if len(j.Proofs) != 0 || e.Decode(j.Body, &q) != nil || !e.ID(q.Skill) {
		return nil, e.Denied
	}
	list, err := directory(j.Office)
	if err != nil {
		return nil, err
	}
	matches := map[string]string{}
	for _, p := range list {
		if p.Expires > j.Clock().Unix() && slices.Contains(p.Skills, q.Skill) {
			digest, err := jcs.Hash(p)
			if err != nil {
				return nil, e.Denied
			}
			matches[p.ID] = digest
		}
	}
	return matches, nil
}

// Replayed orders remain readable when a candidate listing later expires.
func match(o *e.Office, r Route, p Order, at int64, destination string) bool {
	if p.Kind != "contract" || o.Routes["applications"] == nil {
		return p.Application == "" && p.Skill == ""
	}
	list, err := directory(o)
	if err != nil {
		return false
	}
	for _, x := range list {
		if x.ID == p.Performer {
			digest, err := jcs.Hash(x)
			return err == nil && x.Recipient == r.Recipient && p.Terms == x.Terms && at < x.Expires &&
				(destination == "" || destination == x.Address) && slices.Contains(x.Skills, p.Skill) && digest == p.Application
		}
	}
	return false
}
