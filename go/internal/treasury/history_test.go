package treasury

import (
	"context"
	"encoding/json"
	"github.com/Coeternal-LLC/director-office/go/internal/action"
	"os"
	"path/filepath"
	"testing"
	"time"

	"filippo.io/age"
	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/private"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
	"github.com/Coeternal-LLC/director-office/go/internal/trust"
	"github.com/Coeternal-LLC/director-office/go/internal/work"
)

func (l *lab) history(domain string, opening any, steps ...[2]string) []e.Letter {
	return l.historyAt(900, domain, opening, steps...)
}
func (l *lab) historyAt(start int64, domain string, opening any, steps ...[2]string) []e.Letter {
	head, _ := jcs.Hash(opening)
	var out []e.Letter
	for i, pair := range steps {
		role, kind := pair[0], pair[1]
		letter := e.Letter{At: start + int64(i), Kind: kind, Record: digest(kind)}
		body := map[string]any{"scope": l.Pin, "previous": head, "role": role, "kind": kind, "at": letter.At, "record": letter.Record}
		bytes, _ := jcs.Marshal(body)
		letter.Signature = signing.SSHSign(l.keys[role], "coeternal-office-"+domain+"-v1", bytes)
		out = append(out, letter)
		head = e.SHA(bytes)
	}
	return out
}
func TestEncryptedDraftAndSurvivingContractorObligation(t *testing.T) {
	l := testLab(t)
	recipient, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	l.Routes["contract"] = raw(work.Route{Performer: "maker", Recipient: recipient.Recipient().String(), Endpoint: "private", Limit: 7000, Appointment: digest("appointment")})
	order := work.Order{ID: "one", Principal: "spirit", Kind: "contract", Performer: "maker", Recipient: "private",
		Terms: digest("terms"), Brief: "Synthetic work item", Fee: 6000, Due: 1100, Scope: "brief", Exit: "return files", Appointment: digest("appointment")}
	j := l.job("work_draft", "one", order, "authority", "review")
	result, err := work.Handle(j)
	if err != nil {
		t.Fatal(err)
	}
	file, err := private.Open([]byte(result.(map[string]any)["ciphertext"].(string)), recipient)
	if err != nil || file["draft_only"] != true || file["scope"] != l.Pin {
		t.Fatal("wrong encrypted draft", err)
	}
	h := work.History{Order: order, Events: l.history("work", order,
		[2]string{"authority", "offer"}, [2]string{"performer", "accept"}, [2]string{"performer", "attempt"},
		[2]string{"authority", "withdraw"}, [2]string{"witness", "exit"}, [2]string{"performer", "deliver"},
		[2]string{"witness", "witness"}, [2]string{"acceptance", "approve"}, [2]string{"performer", "invoice"})}
	s, err := work.Replay(l.Office, h)
	if err != nil || !s.Stopped || !s.Closed || s.Status != "invoiced" {
		t.Fatal("lost duty", err)
	}
	if !work.Obligation(l.Office, raw(h), "one", "maker", order.Terms, digest("invoice"), account(3).Hex(), 60000000) {
		t.Fatal("exact payment denied")
	}
	for _, amount := range []int64{0, 59999999, 60000001} {
		if work.Obligation(l.Office, raw(h), "one", "maker", order.Terms, digest("invoice"), account(3).Hex(), amount) {
			t.Fatal("unearned charge")
		}
	}
	h.Events[2], h.Events[3] = h.Events[3], h.Events[2]
	if _, err := work.Replay(l.Office, h); err == nil {
		t.Fatal("post-withdrawal work")
	}
}
func TestSeparateTrusteeDelivery(t *testing.T) {
	l := testLab(t)
	l.Routes["trust"] = raw(map[string]any{"instrument": digest("deed"), "trustee": "trustee", "recipient": "offline", "system": "limited", "currency": "USD", "limit_cents": 6000, "payees": map[string]string{}})
	instrument := map[string]any{"action": "revoke", "deed": digest("deed"), "previous": digest("deed"), "principal": "spirit", "trustee": "trustee", "document": digest("text"), "effective": 875, "expires": 1200}
	events := l.history("instrument", instrument, [2]string{"member", "approve"}, [2]string{"spirit", "sign"}, [2]string{"witness", "deliver"})
	call := func(events []e.Letter) error {
		_, err := trust.Handle(l.job("trust_history", "revoke", map[string]any{"instrument": instrument, "events": events}))
		return err
	}
	if call(events) != nil || call(events[:2]) == nil {
		t.Fatal("delivery evidence")
	}
	instrument["principal"] = "creator"
	if call(events) == nil {
		t.Fatal("Creator direction allowed")
	}
}
func TestValuationOnceIncludingInTransit(t *testing.T) {
	l := lot{ID: "one", Cents: 25_000_100, Held: 50, Title: digest("title")}
	s := snapshot{At: 100, Statements: []statement{{"spirit", 100, l.Cents, digest("s"), []lot{l}}, {"creator", 100, 0, digest("c"), nil}, {"trust", 100, 0, digest("t"), nil}}, Transit: []transfer{{"spirit", "trust", "spirit", l, digest("moving")}}}
	v, err := s.value(101)
	if err != nil || v.Excess != 50 || v.MissingTitle {
		t.Fatal(v, err)
	}
	s.Transit[0].In = ""
	if _, err := s.value(101); err == nil {
		t.Fatal("duplicate counted")
	}
	s.Statements[0].Total, s.Statements[0].Lots = 0, nil
	v, err = s.value(101)
	if err != nil || v.Excess != 50 {
		t.Fatal("lost transfer")
	}
	s.Transit[0].Lot.Title = ""
	v, err = s.value(101)
	if err != nil || !v.MissingTitle {
		t.Fatal("title gap")
	}
}
func TestRouterRejectsUnconfiguredInputs(t *testing.T) {
	l := testLab(t)
	j := l.job("pay", "one", map[string]string{"unreviewed": "no"})
	if _, err := pay(j); err == nil {
		t.Fatal("incomplete instruction")
	}
	var x map[string]any
	if e.Decode(json.RawMessage(`{"amount":12,"amount":34}`), &x) == nil {
		t.Fatal("ambiguous values")
	}
}

func TestAnnualPayerWitnessAndZeroBalance(t *testing.T) {
	l := testLab(t)
	recipient, _ := age.GenerateHybridIdentity()
	route := work.Occurrence{Duty: "spirit-delaware-llc-tax", Client: "spirit", Calendar: digest("calendar"), Due: "1970-01-01", Local: "1970-01-01T00:20:00+00:00", Deadline: 1200, Destination: digest("agency"), Recipient: recipient.Recipient().String(), Limit: 10000}
	id := route.Duty + "_" + route.Due
	l.Routes[id] = raw(route)
	p := work.Annual{Occurrence: route, Cents: 6000, Assessment: digest("assessment"), Engagement: digest("preparer"), Clearance: digest("screened")}
	prepare := func() error {
		_, err := work.Handle(l.job("annual_instruction", id, p, "professional", "authority", "review"))
		return err
	}
	if prepare() == nil {
		t.Fatal("wrong payer")
	}
	l.Company = "creator"
	if err := prepare(); err != nil {
		t.Fatal(err)
	}
	complete := func(roles ...string) error {
		_, err := work.Handle(l.job("annual_complete", id, p, append([]string{"professional", "authority", "review", "recipient"}, roles...)...))
		return err
	}
	p.Instruction, p.Payment, p.Posting, p.Accepted, p.PostedAt = digest("pay"), digest("received"), digest("posted"), "tax_posted", 990
	if complete("settlement") == nil || complete("settlement", "spirit") != nil {
		t.Fatal("independent check missing")
	}
	p.Cents, p.Payment, p.Instruction = 0, "", ""
	if complete("spirit") != nil {
		t.Fatal("zero-balance recognition")
	}
	p.Posting, p.Accepted, p.PostedAt = "", "", 0
	if prepare() == nil {
		t.Fatal("zero payment")
	}
	route.Client, route.Duty = "creator", "creator-form-1120"
	id = route.Duty + "_" + route.Due
	l.Routes[id] = raw(route)
	p.Occurrence, p.Return, p.Posting, p.Accepted, p.PostedAt = route, "synthetic return", digest("posted"), "return_accepted_balance_satisfied", 990
	if complete() == nil {
		t.Fatal("missing filing")
	}
	appointment := digest("appointment")
	l.Routes["return"] = raw(work.Route{Performer: "professional", Endpoint: "agency", Appointment: appointment})
	order := work.Order{ID: id, Principal: "creator", Kind: "return", Performer: "professional", Recipient: "agency", Appointment: appointment, Terms: digest("terms"), Brief: "transmit", Due: 1200, Scope: "transmit_only", Exit: "revoke", Filing: digest(p.Return), Representation: digest("agency")}
	p.Filing = &work.History{Order: order, Events: l.history("work", order, [2]string{"professional", "proposal"}, [2]string{"authority", "offer"}, [2]string{"performer", "accept"}, [2]string{"performer", "attempt"}, [2]string{"performer", "deliver"}, [2]string{"recipient", "counterparty"}, [2]string{"witness", "witness"}, [2]string{"acceptance", "approve"}, [2]string{"witness", "exit"})}
	if err := complete(); err != nil {
		t.Fatal(err)
	}
	p.Return += "changed"
	if complete() == nil {
		t.Fatal("changed return")
	}
}

func TestTrustPaymentSurvivesWithdrawal(t *testing.T) {
	l := testLab(t)
	p := trust.Direction{ID: "one", Instrument: digest("deed"), System: "named", Principal: "spirit", Payee: "vendor", Destination: digest("agency"), Invoice: digest("invoice"), Clear: digest("conditions"), Cents: 600, Expires: 904}
	l.Routes["trust"] = raw(map[string]any{"instrument": p.Instrument, "trustee": "agent", "recipient": "draft-only", "system": p.System, "currency": "USD", "limit_cents": 1000, "payees": map[string]string{"vendor": p.Destination}})
	steps := [][2]string{{"spirit", "issue"}, {"trustee", "accept"}, {"trustee_system", "submit"}, {"spirit", "withdraw"}, {"settlement", "confirm"}, {"recipient", "receive"}}
	run := func(steps [][2]string) (any, error) {
		return trust.Handle(l.job("trust_payment_history", p.ID, map[string]any{"direction": p, "events": l.history("trust-payment", p, steps...)}))
	}
	v, err := run(steps)
	if err != nil || v.(map[string]any)["status"] != "received" || v.(map[string]any)["stopped"] != true {
		t.Fatal(err, v)
	}
	v, err = run(steps[:4])
	if err != nil || v.(map[string]any)["status"] != "uncertain" {
		t.Fatal("invented outcome")
	}
	steps[2], steps[3] = steps[3], steps[2]
	if _, err := run(steps); err == nil {
		t.Fatal("submission despite hold")
	}
}

func TestHumanScopeProposalAndCourtStop(t *testing.T) {
	l := testLab(t)
	route := work.Route{Performer: "assistant", Endpoint: "agency", Appointment: digest("appointment")}
	for _, kind := range []string{"lawyer", "accountant", "assent", "court", "regulator", "identity", "notices", "advice"} {
		t.Run(kind, func(t *testing.T) {
			l.Routes[kind] = raw(route)
			p := work.Order{ID: "step", Principal: "spirit", Performer: route.Performer, Recipient: route.Endpoint, Appointment: route.Appointment, Brief: "synthetic step", Terms: digest("terms"), Kind: kind, Due: 1200, Exit: "return records"}
			var steps [][2]string
			switch kind {
			case "identity":
				p.Scope = "identity_only"
			case "notices":
				p.Scope = "forward_only"
			case "advice":
				p.Scope = "brief"
			case "assent":
				p.Scope, p.Representation = "exact_text", digest("representative")
			case "lawyer", "accountant":
				p.Scope = "proposal_only"
				steps = append(steps, [2]string{"professional", "proposal"})
			case "court", "regulator":
				p.Scope, p.Representation, p.Filing = "transmit_only", digest("representative"), digest("filing")
				steps = append(steps, [2]string{"professional", "proposal"})
				j := l.job("work_draft", p.ID, p, "authority", "review")
				j.Run = func(action.Plan, func(string) (any, error)) (any, error) {
					t.Fatal("court route reached dispatch")
					return nil, nil
				}
				if _, err := work.Handle(j); err == nil {
					t.Fatal("unresolved court authority")
				}
			}
			steps = append(steps, [2]string{"authority", "offer"}, [2]string{"performer", "accept"}, [2]string{"performer", "attempt"}, [2]string{"performer", "deliver"})
			if kind != "identity" && kind != "notices" && kind != "advice" {
				steps = append(steps, [2]string{"recipient", "counterparty"})
			}
			steps = append(steps, [2]string{"witness", "witness"}, [2]string{"acceptance", "approve"}, [2]string{"witness", "exit"})
			run := func(steps [][2]string) error {
				_, err := work.Replay(l.Office, work.History{Order: p, Events: l.history("work", p, steps...)})
				return err
			}
			if err := run(steps); err != nil {
				t.Fatal(err)
			}
			if run(steps[1:]) == nil {
				t.Fatal("missing proposal or offer")
			}
			p.Scope = "full_control"
			if run(steps) == nil {
				t.Fatal("unbounded remit")
			}
		})
	}
}

func TestMountedDraftRequiresCoreReservationAndLateCheck(t *testing.T) {
	l := testLab(t)
	l.now = time.Now().Unix()
	recipient, _ := age.GenerateHybridIdentity()
	route := work.Route{Performer: "agent", Endpoint: "private", Recipient: recipient.Recipient().String(), Appointment: digest("appointment")}
	l.Routes["identity"] = raw(route)
	profile := raw(l.Profile)
	l.Pin = e.SHA(profile)
	path := filepath.Join(t.TempDir(), "configuration")
	if err := os.WriteFile(path, profile, 0600); err != nil {
		t.Fatal(err)
	}
	o, err := New(func(k string) string {
		return map[string]string{"OFFICE_OBLIGATIONS": path, "OFFICE_OBLIGATIONS_SHA256": l.Pin}[k]
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := work.Order{ID: "once", Principal: "spirit", Performer: route.Performer, Recipient: route.Endpoint, Appointment: route.Appointment, Brief: "synthetic human check", Terms: digest("terms"), Kind: "identity", Due: l.now + 600, Exit: "stop", Scope: "identity_only"}
	input := l.job("work_draft", p.ID, p, "authority", "review").Request
	key := ""
	checks := 0
	finish := false
	stopped := false
	rpc := func(method string, args, response any) error {
		fields := args.(map[string]any)
		if method != "operation" {
			t.Fatal("wrong method")
		}
		switch fields["mode"] {
		case "prepare":
			plan := fields["plan"].(action.Plan)
			if plan.Capability != "6.8" || !e.Digest(plan.Payload.(string)) {
				t.Fatal("secret exposed")
			}
			key = plan.Key
			return json.Unmarshal(raw(map[string]any{"id": key}), response)
		case "reserve":
			if fields["plan"].(action.Plan).Key != key {
				t.Fatal("changed key")
			}
			return json.Unmarshal(raw(map[string]any{"permitted": true, "seq": 3, "id": key}), response)
		case "check":
			checks++
			if fields["id"] != key {
				return e.Denied
			}
			if stopped && checks >= 2 {
				return e.Denied
			}
		case "finish":
			if stopped != (fields["receipt_sha256"] == nil) {
				t.Fatal("wrong receipt state")
			}
			finish = true
		default:
			t.Fatal("unexpected core command")
		}
		return nil
	}
	run := func(mode string) map[string]any {
		q := map[string]any{"mode": mode, "adapter": "obligations", "input": input}
		if mode == "reserve" {
			q["proof"] = map[string]any{"synthetic": true}
		}
		out, err := action.Execute(context.Background(), raw(q), map[string]action.Handler{"obligations": o}, rpc, func(cap string) bool { return cap == "" || cap == "6.8" })
		if err != nil {
			t.Fatal(err)
		}
		return out.(map[string]any)
	}
	if run("prepare")["receipt"] != nil || checks != 0 || finish {
		t.Fatal("prepared with effect")
	}
	if run("reserve")["state"] != "recorded" || checks < 3 || !finish {
		t.Fatal("missing admission")
	}
	// Independent simulated execution with a withdrawn control before release.
	stopped, checks, finish = true, 0, false
	if v := run("reserve"); v["state"] != "unknown" || v["receipt"] != nil || !finish {
		t.Fatal("post-stop release")
	}
}
