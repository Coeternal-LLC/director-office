package treasury

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/action"
	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/treasury/rail"
)

func settlementFixture() (schedule, release) {
	terms := digest("accepted USDC")
	s := schedule{Case: "final", Instrument: digest("instrument"), Trigger: "permanent_prohibition", Ground: digest("ground"), Access: digest("access"),
		Inventory: digest("inventory"), Priority: digest("priority"), Total: 200,
		Lines: []line{{ID: "a", Payee: "vendor", Obligation: digest("invoice"), Priority: 1, Units: 100}, {ID: "b", Payee: "trust", Obligation: digest("transfer"), Residual: digest("distribution"), Units: 100}},
		Rail: paymentRoute{Wallet: rail.Binding{Payer: account(1).Hex(), Gas: account(2).Hex()}, FeeBudget: 500000,
			Payees: map[string]payee{"vendor": {"debt", account(3).Hex(), terms, 100}, "trust": {"residual", account(4).Hex(), terms, 100}}}}
	r := release{Clearance: digest("clearance"), Next: &payment{Payee: "vendor", Terms: terms, Invoice: digest("invoice"), Screening: digest("screened"), Prior: digest("prior"),
		Units: 100, Gas: 100000, Nonce: 1, Fee: 2, Tip: 1, Start: 998, Stop: 1100}}
	z := &r.Shutdown
	z.Credentials, z.ExitRoles, z.Jobs, z.Trading, z.Transfers, z.Vendors = digest("keys"), digest("roles"), digest("jobs"), digest("trading"), digest("transfers"), digest("vendors")
	return s, r
}
func TestFinalShutdownPriorityAndBothEnds(t *testing.T) {
	l := testLab(t)
	s, r := settlementFixture()
	z := &r.Shutdown
	test := func(id string, allow, shutdown bool) {
		t.Helper()
		op := "settlement"
		roles := []string{"holder", "representative", "review"}
		if shutdown {
			roles = append(roles, "shutdown")
		}
		if len(r.Paid) == 0 && r.Surplus != nil {
			roles = append(roles, "observer")
		}
		if r.Next != nil {
			roles = append(roles, "screening")
		} else {
			op = "settlement_close"
		}
		if len(r.Paid) > 0 {
			roles = append(roles, "observer", "recipient")
		}
		l.Routes["settlement"] = raw(s)
		j := l.job(op, id, r, roles...)
		j.Run = func(plan action.Plan, _ func(string) (any, error)) (any, error) {
			if plan.Capability != "8.7" || plan.Operation != op || !e.Digest(plan.Key) || r.Next != nil && plan.Amount != 100 {
				t.Fatal("ordinary grant")
			}
			return nil, nil
		}
		if _, err := settle(j); (err == nil) != allow {
			t.Fatalf("%s allow=%t err=%v", id, allow, err)
		}
	}
	test("a", true, true)
	test("a", false, false)
	z.Jobs = ""
	test("a", false, true)
	z.Jobs = digest("jobs")
	s.Trigger = "temporary"
	test("a", false, true)
	s.Trigger = "permanent_prohibition"
	r.Next.Payee, r.Next.Invoice = "trust", digest("transfer")
	test("b", false, true)
	s.Lines[0], s.Lines[1] = s.Lines[1], s.Lines[0]
	test("b", false, true)
	s.Lines[0], s.Lines[1] = s.Lines[1], s.Lines[0]
	r.Paid = []discharge{{"a", "0x" + digest("tx-1"), digest("payment"), digest("received")}}
	test("b", true, true)
	r.OpenClaims = true
	test("b", false, true)
	r.OpenClaims = false
	r.Paid = append(r.Paid, discharge{"b", "0x" + digest("tx-2"), digest("payment"), digest("received-2")})
	r.Next = nil
	r.Accounts, r.Retained = digest("accounts"), digest("retained")
	test("final", false, true)
	r.Paid[1].Payment = digest("payment-2")
	test("final", true, true)
	r.InTransit = true
	test("final", false, true)
}

func TestSettlementDispatchAndFinality(t *testing.T) {
	l := testLab(t)
	s, r := settlementFixture()
	payer, gas := account(3), account(4)
	s.Rail.RPC = "https://chain.test"
	s.Rail.Wallet = rail.Binding{Socket: guestSocket(t), App: "assigned", Compose: "approved", Payer: payer.Hex(), Gas: gas.Hex()}
	token, _ := eth.ParseAddress(rail.Token)
	domain := eth.DomainSeparator("USD Coin", "2", rail.Chain, token)
	targets := []*eth.Account{account(7), account(8)}
	for i, x := range s.Lines {
		dest := s.Rail.Payees[x.Payee]
		dest.Address = targets[i].Hex()
		s.Rail.Payees[x.Payee] = dest
	}
	l.Routes["settlement"] = raw(s)
	// Each run exercises the production callback with an isolated guest socket
	// and an in-memory transport. The independent Office ticket remains a stub.
	events := map[string][]logFixture{}
	observed := ""
	balance := int64(200)
	attempts := 0
	final := true
	interrupt := false
	rpc := stubRPC(t, func(method string, params []json.RawMessage) (any, error) {
		switch method {
		case "eth_chainId":
			return "0x2105", nil
		case "eth_getBalance":
			if interrupt {
				l.Available = func() bool { return false }
			}
			return "0x493e0", nil
		case "eth_getTransactionCount":
			return fmt.Sprintf("0x%x", attempts+1), nil
		case "eth_call":
			var call map[string]string
			if json.Unmarshal(params[0], &call) != nil || call["to"] != rail.Token {
				t.Fatal("unapproved asset")
			}
			switch call["data"][:10] {
			case eth.Hex(sel("decimals()")):
				return eth.Hex(word(6)), nil
			case eth.Hex(sel("DOMAIN_SEPARATOR()")):
				return eth.Hex(domain), nil
			case eth.Hex(sel("balanceOf(address)")):
				return eth.Hex(word(balance)), nil
			case eth.Hex(sel("authorizationState(address,bytes32)")):
				return eth.Hex(word(0)), nil
			}
		case "eth_sendRawTransaction":
			var wire string
			if attempts >= 2 || json.Unmarshal(params[0], &wire) != nil {
				t.Fatal("duplicate broadcast")
			}
			data := unhex(wire)
			tx, who, err := eth.DecodeTx(data)
			if err != nil || tx.To != token || tx.ChainID != rail.Chain || who != gas.Address || tx.Value.Sign() != 0 {
				t.Fatal("wrong fee wallet")
			}
			a, err := eth.ParseTransferAuthorization(tx.Data)
			if err != nil {
				t.Fatal(err)
			}
			signer, err := a.Signer(domain)
			task := l.job("settlement", s.Lines[attempts].ID, r)
			nonce := rail.Nonce(task, "settlement", payer.Hex())
			if err != nil || signer != payer.Address || a.From != payer.Address || a.To != targets[attempts].Address || a.Value.Int64() != 100 || a.Nonce != nonce {
				t.Fatal("unapproved transfer")
			}
			observed = eth.Hex(eth.Keccak256(data))
			events[observed] = []logFixture{
				{rail.Token, []string{eth.TransferTopic, eth.AddressTopic(a.From), eth.AddressTopic(a.To)}, word(100)},
				{rail.Token, []string{topic("AuthorizationUsed(address,bytes32)"), eth.AddressTopic(a.From), eth.Hex(nonce[:])}, nil}}
			attempts++
			balance -= 100
			if attempts == 1 {
				return nil, io.ErrUnexpectedEOF
			}
			return observed, nil
		case "eth_getTransactionReceipt", "eth_getBlockByNumber":
			var tx string
			if json.Unmarshal(params[0], &tx) != nil {
				t.Fatal("invalid chain request")
			}
			n := 2
			if !final {
				n = 100
			}
			return canonical(t, tx, n, events[tx], method, params)
		}
		t.Fatal(method)
		return nil, e.Denied
	})
	run := func(id string) (any, error) {
		op := "settlement"
		roles := []string{"holder", "representative", "review", "shutdown"}
		if len(r.Paid) > 0 {
			roles = append(roles, "observer", "recipient")
		}
		if len(r.Paid) == 0 && r.Surplus != nil {
			roles = append(roles, "observer")
		}
		if r.Next != nil {
			roles = append(roles, "screening")
		} else {
			op = "settlement_close"
		}
		return settleUsing(l.job(op, id, r, roles...), rpc.Client)
	}
	balance++
	if _, err := run("a"); err == nil || attempts != 0 {
		t.Fatal("unaccounted surplus")
	}
	r.Surplus = &surplus{Units: 1, Record: digest("independent surplus record")}
	if _, err := run("a"); err != e.Uncertain || attempts != 1 {
		t.Fatal("ambiguous payment", err)
	}
	if _, err := run("a"); err == nil || attempts != 1 {
		t.Fatal("inventory drift")
	}
	r.Paid = []discharge{{"a", observed, digest("receipt-a"), digest("received-a")}}
	r.Next.Invoice, r.Next.Payee, r.Next.Nonce = digest("transfer"), "trust", 2
	if _, err := run("b"); err == nil || attempts != 1 {
		t.Fatal("residual while surplus unresolved")
	}
	r.Surplus = nil
	balance-- // independent disposal, outside the Office
	final = false
	if _, err := run("b"); err == nil || attempts != 1 {
		t.Fatal("unfinalized prior payment")
	}
	final, interrupt = true, true
	if _, err := run("b"); err == nil || attempts != 1 {
		t.Fatal("late withdrawal")
	}
	interrupt = false
	l.Available = func() bool { return true }
	if v, err := run("b"); err != nil || attempts != 2 || v.(map[string]any)["status"] != "submitted" {
		t.Fatal("residual", err)
	}
	r.Paid = append(r.Paid, discharge{"b", observed, digest("receipt-b"), digest("received-b")})
	r.Next = nil
	r.Retained, r.Accounts = digest("retained"), digest("accounts")
	if v, err := run("final"); err != nil || v.(map[string]any)["status"] != "accounts_reconciled" {
		t.Fatal("closure", err)
	}
}

func TestOfflineCutoverPinsPriorPaymentsAndReplaysExpiredEvidence(t *testing.T) {
	l := testLab(t)
	// Keep a distinct custodian attestation, even with no online Office.
	l.keys["custodian"], l.Keys["custodian"] = l.keys["witness"], l.Keys["witness"]
	delete(l.keys, "witness")
	delete(l.Keys, "witness")
	s, r := settlementFixture()
	first := discharge{"a", topic("tx-a"), digest("paid-a"), digest("received-a")}
	s.Recovery = &cutover{OfficeHead: digest("office"), Fence: r.Shutdown.Trading, Register: digest("register"), Clear: true, Prior: []discharge{first}}
	l.Routes["settlement"] = raw(s)
	var records []Reservation
	commit := func(item Reservation) error { records = append(records, item); return nil }
	r.Previous = l.Pin
	issue := func(id string) e.Job {
		op := "settlement"
		roles := []string{"holder", "review", "representative", "shutdown", "custodian"}
		if len(r.Paid) > 0 {
			roles = append(roles, "observer", "recipient")
		}
		if len(r.Paid) == 0 && r.Surplus != nil {
			roles = append(roles, "observer")
		}
		if r.Next != nil {
			roles = append(roles, "screening")
		} else {
			op = "settlement_close"
		}
		return l.job(op, id, r, roles...)
	}
	run := func(j e.Job) error {
		_, err := Recover(l.Office, records, j.Request, r.Previous, r.Shutdown.Trading, commit)
		return err
	}
	if run(issue("a")) == nil || len(records) > 0 {
		t.Fatal("repayment of prior debt")
	}
	r.Paid = []discharge{first}
	r.Next.Invoice, r.Next.Payee = digest("transfer"), "trust"
	if _, err := settle(issue("b")); err == nil {
		t.Fatal("online use of recovery profile")
	}
	s.Recovery.Clear = false
	l.Routes["settlement"] = raw(s)
	if run(issue("b")) == nil {
		t.Fatal("uncertain prior register")
	}
	s.Recovery.Clear = true
	l.Routes["settlement"] = raw(s)
	// A stop during durable commit withholds the export but never unspends it.
	l.Check = func(context.Context, string) error {
		if len(records) > 0 {
			return e.Denied
		}
		return nil
	}
	if run(issue("b")) != e.Uncertain || len(records) != 1 {
		t.Fatal("late stop")
	}
	l.Check = func(context.Context, string) error { return nil }
	head, err := jcs.Hash(records[0])
	if err != nil {
		t.Fatal(err)
	}
	r.Previous = head
	if run(issue("b")) == nil {
		t.Fatal("duplicate export after restart")
	}
	l.now += 600
	r.Next = nil
	r.Accounts, r.Retained = digest("accounts"), digest("retained")
	r.Paid = append(r.Paid, discharge{"b", topic("tx-b"), digest("paid-b"), digest("received-b")})
	r.Paid[0].Received = digest("different receipt")
	if run(issue("final")) == nil {
		t.Fatal("replaced receipt")
	}
	r.Paid[0] = first
	if err := run(issue("final")); err != nil || len(records) != 2 {
		t.Fatal("lost late receipt", err)
	}
}

// The injected per-RPC latency advances only the fixture clock. Count
// actual JSON-RPC requests. No external service or sleeping is involved.
func TestSettlementReadBudget(t *testing.T) {
	for _, count := range []int{1, 32, 128} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			l := testLab(t)
			s, r := settlementFixture()
			s.Total = int64(count * 100)
			s.Lines = nil
			r.Next = nil
			r.Accounts, r.Retained = digest("closed"), digest("retained")
			payer, payee := account(1), account(3)
			token, _ := eth.ParseAddress(rail.Token)
			domain := eth.DomainSeparator("USD Coin", "2", rail.Chain, token)
			events := map[string][]logFixture{}
			for i := range count {
				id := fmt.Sprintf("claim-%d", i)
				s.Lines = append(s.Lines, line{ID: id, Obligation: digest(id), Priority: 1, Units: 100, Payee: "vendor"})
				tx := topic("tx-" + id)
				r.Paid = append(r.Paid, discharge{id, tx, digest("payment-" + id), digest("received-" + id)})
				original := e.Job{Office: l.Office, Request: e.Request{ID: id}}
				nonce := rail.Nonce(original, "settlement", payer.Hex())
				events[tx] = []logFixture{
					{rail.Token, []string{eth.TransferTopic, eth.AddressTopic(payer.Address), eth.AddressTopic(payee.Address)}, word(100)},
					{rail.Token, []string{topic("AuthorizationUsed(address,bytes32)"), eth.AddressTopic(payer.Address), eth.Hex(nonce[:])}, nil},
				}
			}
			delay := 389 * time.Millisecond
			var elapsed time.Duration
			l.Clock = func() time.Time { return time.Unix(l.now, 0).Add(elapsed) }
			var calls, heads, receipts, blocks int
			failure := ""
			rpc := stubRPC(t, func(method string, params []json.RawMessage) (any, error) {
				calls++
				elapsed += delay
				switch method {
				case "eth_chainId":
					if failure == "chain" {
						return "0x1", nil
					}
					return "0x2105", nil
				case "eth_call":
					var q map[string]string
					if json.Unmarshal(params[0], &q) != nil || q["to"] != rail.Token {
						t.Fatal("asset")
					}
					switch q["data"] {
					case eth.Hex(sel("DOMAIN_SEPARATOR()")):
						return eth.Hex(domain), nil
					case eth.Hex(sel("decimals()")):
						return eth.Hex(word(6)), nil
					case eth.Hex(join(sel("balanceOf(address)"), address(payer.Hex()))):
						return eth.Hex(word(0)), nil
					}
				case "eth_getBlockByNumber", "eth_getTransactionReceipt":
					var tag string
					if json.Unmarshal(params[0], &tag) != nil {
						t.Fatal("bad tag")
					}
					switch {
					case method == "eth_getTransactionReceipt":
						receipts++
					case tag == "finalized":
						heads++
						if failure == "head" {
							return map[string]string{"number": "0x1", "hash": topic("not final")}, nil
						}
					default:
						blocks++
						if failure == "canonical" && blocks == count {
							return map[string]string{"number": tag, "hash": topic("wrong hash")}, nil
						}
					}
					return canonical(t, tag, 2, events[tag], method, params)
				}
				t.Fatal("unexpected request", method)
				return nil, e.Denied
			})
			s.Rail.RPC = rpc.URL
			l.Routes["settlement"] = raw(s)
			job := l.job("settlement_close", s.Case, r, "holder", "representative", "review", "shutdown", "observer", "recipient")
			// Compare the old sequence of independent verifications, ignoring
			// the deadline for this measurement of the full read workload.
			for _, d := range r.Paid {
				original := job
				original.ID = d.ID
				if err := rpc.Finalized(job.Context, d.Transaction, payer.Hex(), payee.Hex(), 100, rail.Nonce(original, "settlement", payer.Hex())); err != nil {
					t.Fatal(err)
				}
			}
			if err := rpc.Inventory(job.Context, payer.Hex(), 0); err != nil || calls != 6*count+4 {
				t.Fatal("baseline", err, calls)
			}
			baseline, oldDelay := calls, elapsed
			check := func(mode string) error {
				failure = mode
				calls, heads, receipts, blocks, elapsed = 0, 0, 0, 0, 0
				_, err := settleUsing(job, rpc.Client)
				return err
			}
			if err := check(""); err != nil || calls != 2*count+5 || heads != 1 || blocks != count || receipts != count {
				t.Fatal("batch", err, calls, heads, blocks, receipts)
			}
			t.Logf("discharges=%d baseline=%d simulated=%s batch=%d simulated=%s receipts=%d blocks=%d heads=%d", count, baseline, oldDelay, calls, elapsed, receipts, blocks, heads)
			for _, mode := range []string{"canonical", "head", "chain"} {
				if err := check(mode); err == nil {
					t.Fatal("lost check or stale cache", mode)
				}
			}
			delay = 61 * time.Second
			if err := check(""); err == nil || receipts > 0 {
				t.Fatal("read continued after authority expiry", err, receipts)
			}
		})
	}
}
