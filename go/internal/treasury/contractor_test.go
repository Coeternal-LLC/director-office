package treasury

import (
	"bytes"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/private"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
	"github.com/Coeternal-LLC/director-office/go/internal/work"
)

func TestPrivateApplicantSelectionBoundToOfferAndPayee(t *testing.T) {
	l := testLab(t)
	worker, _ := age.GenerateHybridIdentity()
	p := work.Applicant{ID: "maker", Identity: digest("authenticated"), Recipient: worker.Recipient().String(), Terms: digest("terms"), Address: account(2).Hex(), Skills: []string{"art"}, Expires: 1010}
	msg, err := jcs.Marshal(map[string]any{"company": l.Company, "project": l.Project, "account": l.Account, "applicant": p})
	if err != nil {
		t.Fatal(err)
	}
	list := []work.Application{{Person: p, Signature: signing.SSHSign(l.keys["applicant_maker"], "coeternal-office-application-v1", msg)}}
	l.Routes["applications"] = raw(list)
	search := func() (map[string]string, error) {
		result, err := work.Handle(l.job("work_search", "one", map[string]string{"skill": "art"}))
		if err != nil {
			return nil, err
		}
		return result.(map[string]string), nil
	}
	found, err := search()
	if err != nil || found[p.ID] == "" || bytes.Contains(raw(found), []byte(p.Address)) {
		t.Fatal("private application", err)
	}
	route := work.Route{Performer: p.ID, Endpoint: "private", Recipient: p.Recipient, Appointment: digest("agent"), Limit: 200}
	l.Routes["contract"] = raw(route)
	order := work.Order{Application: found[p.ID], Skill: "art", ID: "one", Principal: "spirit", Kind: "contract", Performer: p.ID, Recipient: "private", Appointment: route.Appointment, Brief: "Synthetic", Terms: p.Terms, Fee: 100, Due: 1100, Scope: "brief", Exit: "return files"}
	offer := func() error {
		v, err := work.Handle(l.job("work_draft", order.ID, order, "authority", "review"))
		if err == nil {
			if _, err = private.Open([]byte(v.(map[string]any)["ciphertext"].(string)), worker); err != nil {
				t.Fatal(err)
			}
		}
		return err
	}
	if err := offer(); err != nil {
		t.Fatal(err)
	}
	order.Skill = "other"
	if offer() == nil {
		t.Fatal("unoffered service")
	}
	order.Skill = "art"
	l.now = 1011
	if result, err := search(); err != nil || len(result) != 0 || offer() == nil {
		t.Fatal("expired application")
	}
	h := work.History{Order: order, Events: l.history("work", order, [2]string{"authority", "offer"}, [2]string{"performer", "accept"}, [2]string{"performer", "attempt"}, [2]string{"performer", "deliver"}, [2]string{"witness", "witness"}, [2]string{"acceptance", "approve"}, [2]string{"witness", "exit"}, [2]string{"performer", "invoice"})}
	due := func(to string) bool {
		return work.Obligation(l.Office, raw(h), order.ID, p.ID, p.Terms, digest("invoice"), to, 1000000)
	}
	if !due(p.Address) || due(account(3).Hex()) {
		t.Fatal("changed merchant or lost obligation")
	}
	list[0].Person.Address = account(3).Hex()
	l.Routes["applications"] = raw(list)
	if _, err := search(); err == nil {
		t.Fatal("unsigned change")
	}
}

func TestSyntheticContractorTaxSeparateStagesAndRejection(t *testing.T) {
	l := testLab(t)
	l.now = time.Date(2026, 10, 31, 0, 0, 0, 0, time.UTC).Unix()
	preparer, _ := age.GenerateHybridIdentity()
	s := work.TaxSubject{Fixture: true, Company: l.Company, Performer: "maker", Year: 2026, Business: digest("business"), Recipient: digest("tax recipient")}
	l.Routes["tax_fixture"] = raw(map[string]any{"subject": s, "preparer": preparer.Recipient().String(), "max_fee_cents": 150})
	route := work.Route{Performer: s.Performer, Endpoint: "private", Appointment: digest("agent"), Limit: 20000}
	l.Routes["contract"] = raw(route)
	order := work.Order{ID: "one", Principal: l.Company, Kind: "contract", Performer: s.Performer, Recipient: route.Endpoint, Appointment: route.Appointment, Brief: "Synthetic", Terms: digest("terms"), Fee: 10000, Due: l.now + 120, Scope: "brief", Exit: "return files"}
	h := work.History{Order: order, Events: l.historyAt(l.now-300, "work", order, [2]string{"authority", "offer"}, [2]string{"performer", "accept"}, [2]string{"performer", "attempt"}, [2]string{"performer", "deliver"}, [2]string{"witness", "witness"}, [2]string{"acceptance", "approve"}, [2]string{"witness", "exit"}, [2]string{"performer", "invoice"}, [2]string{"settlement", "paid"})}
	p := work.TaxPacket{Subject: s, W9: l.historyAt(l.now-500, "tax-w9-fixture", s, [2]string{"authority", "request"}, [2]string{"tax_service", "url_generated"}, [2]string{"tax_service", "completed"})}
	status := func() (map[string]any, error) {
		v, err := work.Handle(l.job("tax_fixture", "2026_maker", p))
		if err != nil {
			return nil, err
		}
		return v.(map[string]any), nil
	}
	r, err := status()
	if err != nil || r["stage"] != "completed" {
		t.Fatal(err)
	}
	p.NEC = &work.NEC{W9: r["head"].(string), RecipientMatch: digest("recipient match"), Review: digest("qualified review"), Paid: []work.History{h}, Additional: 100, Total: 10100, Fee: 100}
	steps := [][2]string{{"professional", "prepared"}, {"tax_service", "created"}, {"review", "approved"}, {"recipient", "copy"}, {"authority", "release"}, {"tax_service", "transmitted"}, {"tax_service", "rejected"}}
	set := func(steps [][2]string) { p.Filing = l.historyAt(l.now-30, "tax-nec-fixture", p.NEC, steps...) }
	set(steps[:1])
	v, err := work.Handle(l.job("tax_fixture_draft", "2026_maker", p, "professional", "authority", "review"))
	if err != nil {
		t.Fatal(err)
	}
	opened, err := private.Open([]byte(v.(map[string]any)["ciphertext"].(string)), preparer)
	if err != nil || opened["draft_only"] != true {
		t.Fatal("unsealed tax exercise")
	}
	set(steps)
	result, err := status()
	if err != nil || result["stage"] != "rejected" || result["filed_by_office"] != false {
		t.Fatal("false filing", err)
	}
	set(append(append([][2]string{}, steps[:2]...), steps[3:]...))
	if _, err := status(); err == nil {
		t.Fatal("omitted draft review")
	}
	p.NEC.Total++
	set(steps)
	if _, err := status(); err == nil {
		t.Fatal("misstated amount")
	}
	p.NEC.Total--
	p.NEC.Paid = append(p.NEC.Paid, h)
	p.NEC.Total += order.Fee
	set(steps)
	if _, err := status(); err == nil {
		t.Fatal("duplicate contract")
	}
	p.Subject.Fixture = false
	if _, err := status(); err == nil {
		t.Fatal("live data")
	}
}
