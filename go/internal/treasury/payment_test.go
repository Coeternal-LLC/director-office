package treasury

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/action"
	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
	"github.com/Coeternal-LLC/director-office/go/internal/treasury/rail"
)

func raw(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
func digest(s string) string { return e.SHA([]byte(s)) }

type lab struct {
	*e.Office
	keys map[string]ed25519.PrivateKey
	now  int64
}

func testLab(t *testing.T) *lab {
	t.Helper()
	l := &lab{Office: &e.Office{Profile: e.Profile{Company: "spirit", Project: "sample", Account: "main", Keys: map[string]string{}, Routes: map[string]json.RawMessage{}},
		Pin: digest("scope"), Available: func() bool { return true }, Check: func(context.Context, string) error { return nil }}, keys: map[string]ed25519.PrivateKey{}, now: 1000}
	l.Clock = func() time.Time { return time.Unix(l.now, 0) }
	for _, role := range []string{"authority", "review", "screening", "acceptance", "performer", "witness", "settlement", "trustee", "member", "observer", "spirit", "creator", "professional", "holder", "representative", "shutdown", "recipient", "forced_inclusion", "trustee_system", "beneficiary", "applicant_maker", "tax_service"} {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		l.Keys[role], l.keys[role] = signing.PublicKeyLine(pub, role), priv
	}
	return l
}
func (l *lab) job(op, id string, body any, roles ...string) e.Job {
	r := e.Request{Op: op, ID: id, Body: raw(body)}
	for _, role := range roles {
		p := e.Proof{Role: role, Issued: l.now, Until: l.now + 120, Record: digest(role)}
		statement, _ := l.Statement(r, p)
		b, _ := jcs.Marshal(statement)
		p.Signature = signing.SSHSign(l.keys[role], "coeternal-office-obligation-v1", b)
		r.Proofs = append(r.Proofs, p)
	}
	return e.Job{Office: l.Office, Request: r, Context: context.Background(), Run: func(p action.Plan, s func(string) (any, error)) (any, error) { return s(p.Key) }}
}
func TestExactRoleChecksAndProfileWithdrawal(t *testing.T) {
	l := testLab(t)
	path := filepath.Join(t.TempDir(), "scope")
	save := func() func(string) string {
		b := raw(l.Profile)
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		return func(k string) string {
			return map[string]string{"OFFICE_OBLIGATIONS": path, "OFFICE_OBLIGATIONS_SHA256": e.SHA(b)}[k]
		}
	}
	if h, err := New(func(string) string { return "" }, nil); h != nil || err != nil {
		t.Fatal("not off")
	}
	env := save()
	o, err := e.Load(env, l.Check)
	if err != nil {
		t.Fatal(err)
	}
	l.Pin = o.Pin
	l.Available = o.Available
	run := func(j e.Job) (any, error) {
		return j.Do("3.2", "pay", "usdc_micro", 123, []string{"authority", "screening"}, func(id string) (any, error) { return id, nil })
	}
	j := l.job("pay", "same", map[string]int{"amount": 123}, "authority", "screening")
	key, err := run(j)
	if err != nil {
		t.Fatal(err)
	}
	j.Body = raw(map[string]int{"amount": 456})
	if _, err := run(j); err == nil {
		t.Fatal("mutated payload")
	}
	l.now++
	next := l.job("pay", "same", map[string]int{"amount": 123}, "screening", "authority")
	if v, err := run(next); err != nil || v != key {
		t.Fatal("reapproval changed key")
	}
	if _, err := run(l.job("pay", "other", 1, "authority", "authority")); err == nil {
		t.Fatal("repeated role")
	}
	next.Run = func(p action.Plan, send func(string) (any, error)) (any, error) {
		if err := os.WriteFile(path+".halt", nil, 0600); err != nil {
			t.Fatal(err)
		}
		return send(p.Key)
	}
	if _, err := run(next); err == nil {
		t.Fatal("late withdrawal")
	}
	l.Keys["screening"] = l.Keys["authority"]
	if _, err := e.Load(save(), l.Check); err == nil {
		t.Fatal("shared signing authority")
	}
	for _, s := range []string{`{"op":"a","op":"b"}`, `{"op":"a","ID":"b","body":{},"proofs":[]}`, `{"op":"a","id":"b","body":{},"proofs":[],"extra":true}`} {
		var x e.Request
		if e.Decode([]byte(s), &x) == nil {
			t.Fatal("unexpected input")
		}
	}
}

type transport func(*http.Request) (*http.Response, error)

func (t transport) RoundTrip(r *http.Request) (*http.Response, error) { return t(r) }
func reply(code int, v any) *http.Response {
	return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw(v)))}
}
func account(b byte) *eth.Account {
	v, err := eth.NewAccount(bytes.Repeat([]byte{b}, 32))
	if err != nil {
		panic(err)
	}
	return v
}
func TestBaseUSDCExactTransactionAndUnknownReply(t *testing.T) {
	l := testLab(t)
	payer, gas, merchant := account(1), account(2), account(3)
	wallet := &rail.Wallet{Payer: payer, Gas: gas}
	p := payment{Payee: "seller", Terms: digest("terms"), Invoice: digest("invoice"), Screening: digest("screened"), Prior: digest("prior"),
		Units: 1_000_000, Gas: 100_000, Nonce: 4, Fee: 2, Tip: 1, Start: 999, Stop: 1050}
	target := payee{Purpose: "supplier", Address: merchant.Hex(), Terms: p.Terms, Limit: p.Units}
	route := paymentRoute{FeeBudget: 300000, Payees: map[string]payee{"seller": target}, Wallet: rail.Binding{Payer: payer.Hex(), Gas: gas.Hex()}}
	l.Routes["treasury"] = raw(route)
	j := l.job("pay", p.Invoice, p, "authority", "screening")
	j.Run = func(plan action.Plan, _ func(string) (any, error)) (any, error) {
		if plan.Capability != "3.2" || !e.Digest(plan.Key) || plan.Amount != p.Units {
			t.Fatal("incorrect plan")
		}
		return nil, nil
	}
	if _, err := pay(j); err != nil {
		t.Fatal(err)
	}
	token, _ := eth.ParseAddress(rail.Token)
	domain := eth.DomainSeparator("USD Coin", "2", rail.Chain, token)
	submissions := 0
	stop := false
	rpc := rail.RPC{URL: "https://chain.test", Client: &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
		var req struct {
			Method string
			Params []json.RawMessage
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatal(err)
		}
		var result any
		switch req.Method {
		case "eth_chainId":
			result = "0x2105"
		case "eth_getBalance":
			result = "0x493e0"
			if stop {
				l.now = p.Stop
			}
		case "eth_getTransactionCount":
			result = "0x4"
		case "eth_call":
			var call map[string]string
			if json.Unmarshal(req.Params[0], &call) != nil || call["to"] != rail.Token {
				t.Fatal("wrong asset")
			}
			switch call["data"][:10] {
			case eth.Hex(eth.Keccak256([]byte("DOMAIN_SEPARATOR()"))[:4]):
				result = eth.Hex(domain)
			case "0x313ce567":
				result = fmt.Sprintf("0x%064x", 6)
			case "0x70a08231":
				result = fmt.Sprintf("0x%064x", p.Units)
			default:
				result = fmt.Sprintf("0x%064x", 0)
			}
		case "eth_sendRawTransaction":
			submissions++
			var txhex string
			if json.Unmarshal(req.Params[0], &txhex) != nil {
				t.Fatal("bad raw transaction")
			}
			b, err := hex.DecodeString(txhex[2:])
			if err != nil {
				t.Fatal(err)
			}
			tx, who, err := eth.DecodeTx(b)
			if err != nil || who != gas.Address || tx.ChainID != rail.Chain || tx.To != token || tx.Value.Sign() != 0 || tx.Nonce != 4 {
				t.Fatal("wrong envelope")
			}
			auth, err := eth.ParseTransferAuthorization(tx.Data)
			if err != nil {
				t.Fatal(err)
			}
			signer, err := auth.Signer(domain)
			if err != nil || signer != payer.Address || auth.From != signer || auth.To != merchant.Address || auth.Value.Int64() != p.Units || auth.ValidBefore.Int64() != p.Stop {
				t.Fatal("wrong signed authorization")
			}
			return nil, io.ErrUnexpectedEOF
		default:
			t.Fatalf("unexpected method %s", req.Method)
		}
		return reply(200, map[string]any{"jsonrpc": "2.0", "id": 1, "result": result}), nil
	})}}
	if _, err := send(j, "one", route, p, target, wallet, rpc); err != e.Uncertain || submissions != 1 {
		t.Fatal("lost response", err)
	}
	stop = true
	if _, err := send(j, "two", route, p, target, wallet, rpc); err != e.Denied || submissions != 1 {
		t.Fatal("expired in preparation", err)
	}
}
func TestX402ChangedPriceAndWithdrawal(t *testing.T) {
	l := testLab(t)
	payer, merchant := account(4), account(5)
	j := l.job("x402", "one", 1, "authority", "screening")
	r := rail.Resource{URL: "https://reports.test/a", Description: "report", MIME: "application/json"}
	price := "501"
	sent := 0
	withdrawn := false
	c := &http.Client{Transport: transport(func(req *http.Request) (*http.Response, error) {
		if req.Header.Get("PAYMENT-SIGNATURE") == "" {
			x := reply(402, nil)
			x.Header.Set("PAYMENT-REQUIRED", base64.StdEncoding.EncodeToString(raw(rail.Challenge{Version: 2, Resource: r, Accepts: []rail.Requirement{{Scheme: "exact", Network: rail.Network, Asset: rail.Token, To: merchant.Hex(), Amount: price, Timeout: 30, Extra: map[string]string{"name": "USD Coin", "version": "2"}}}})))
			if withdrawn {
				l.Available = func() bool { return false }
			}
			return x, nil
		}
		sent++
		data, err := base64.StdEncoding.DecodeString(req.Header.Get("PAYMENT-SIGNATURE"))
		if err != nil || !bytes.Contains(data, []byte(payer.Hex())) || !bytes.Contains(data, []byte(merchant.Hex())) {
			t.Fatal("wrong authorization")
		}
		x := reply(200, map[string]int{"count": 2})
		x.Header.Set("PAYMENT-RESPONSE", base64.StdEncoding.EncodeToString(raw(map[string]any{"success": true, "payer": payer.Hex(), "network": rail.Network, "transaction": "0x" + digest("tx")})))
		return x, nil
	})}
	call := func() error {
		_, err := rail.PaidJSON(j, "one", c, payer, "GET", r, merchant.Hex(), 500, "x402", rail.RPC{})
		return err
	}
	if call() == nil || sent != 0 {
		t.Fatal("unapproved price")
	}
	price = "500"
	if err := call(); err != nil || sent != 1 {
		t.Fatal("bound challenge", err)
	}
	withdrawn = true
	if call() == nil || sent != 1 {
		t.Fatal("withdrawn after challenge")
	}
}
