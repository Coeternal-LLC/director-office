package treasury

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
	"github.com/Coeternal-LLC/director-office/go/internal/treasury/rail"
)

func guestSocket(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "office-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "agent")
	listen, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	server := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var data map[string]any
		if json.NewDecoder(r.Body).Decode(&data) != nil {
			t.Error("invalid guest request")
			return
		}
		answer := map[string]any{}
		switch r.URL.Path {
		case "/v1/Info":
			answer["app_id"], answer["compose_hash"] = "assigned", "approved"
		case "/v1/GetKey":
			v := map[any]byte{"coeternal/sample/Spirit/base/treasury/v1": 1, "coeternal/sample/Spirit/base/supplier-gas/v1": 2,
				"coeternal/sample/Spirit/base/settlement/v1": 3, "coeternal/sample/Spirit/base/settlement-gas/v1": 4}[data["domain"]]
			if v == 0 || data["algorithm"] != "secp256k1" {
				t.Error("incorrect domain")
			}
			answer["key"] = hex.EncodeToString(bytes.Repeat([]byte{v}, 32))
		case "/v1/Attest":
			if !e.Digest(data["report_data"].(string)) {
				t.Error("missing binding")
			}
			answer["attestation"] = "synthetic"
		default:
			t.Error("unexpected guest request")
		}
		json.NewEncoder(w).Encode(answer)
	})}
	go server.Serve(listen)
	t.Cleanup(func() { server.Close() })
	return path
}
func TestCustodyPinnedWalletAndApp(t *testing.T) {
	l := testLab(t)
	path := guestSocket(t)
	j := l.job("custody", "one", struct{}{}, "authority")
	b := rail.Binding{Socket: path, App: "assigned", Compose: "approved", Payer: account(1).Hex(), Gas: account(2).Hex()}
	if wallet, err := rail.Open(j, "treasury", "", b); err != nil || wallet.Quote != "synthetic" {
		t.Fatal(err)
	}
	j.Op = "pay"
	if wallet, err := rail.Open(j, "treasury", "", b); err != nil || wallet.Quote != "" {
		t.Fatal("unexpected payment quote", err)
	}
	if _, err := rail.Open(j, "settlement", "", b); err == nil {
		t.Fatal("trading key reused")
	}
	b.Payer, b.Gas = account(3).Hex(), account(4).Hex()
	if _, err := rail.Open(j, "settlement", "", b); err != nil {
		t.Fatal(err)
	}
	b.Compose = "other"
	if _, err := rail.Open(j, "settlement", "", b); err == nil {
		t.Fatal("unexpected guest")
	}
}
func TestUSDCFinalityExactAuthorization(t *testing.T) {
	payer, to := account(1), account(2)
	token, _ := eth.ParseAddress(rail.Token)
	transaction := topic("payment")
	nonce := [32]byte{1}
	domain := eth.DomainSeparator("USD Coin", "2", rail.Chain, token)
	events := []logFixture{
		{rail.Token, []string{eth.TransferTopic, eth.AddressTopic(payer.Address), eth.AddressTopic(to.Address)}, word(100)},
		{rail.Token, []string{topic("AuthorizationUsed(address,bytes32)"), eth.AddressTopic(payer.Address), eth.Hex(nonce[:])}, nil}}
	height := 2
	r := stubRPC(t, func(m string, ps []json.RawMessage) (any, error) {
		switch m {
		case "eth_chainId":
			return "0x2105", nil
		case "eth_call":
			var q map[string]string
			if json.Unmarshal(ps[0], &q) != nil || q["to"] != rail.Token {
				t.Fatal("wrong token")
			}
			if q["data"] == "0x313ce567" {
				return eth.Hex(word(6)), nil
			}
			return eth.Hex(domain), nil
		default:
			return canonical(t, transaction, height, events, m, ps)
		}
	})
	check := func() error { return r.Finalized(context.Background(), transaction, payer.Hex(), to.Hex(), 100, nonce) }
	if err := check(); err != nil {
		t.Fatal(err)
	}
	height = 50
	if check() == nil {
		t.Fatal("not finalized")
	}
	height = 2
	nonce[2] = 1
	if check() == nil {
		t.Fatal("wrong authorization")
	}
	nonce[2] = 0
	events = append(events, events[0])
	if check() == nil {
		t.Fatal("extra transfer")
	}
}

func TestPaymentObservationX402AndUnusedAfterDeadline(t *testing.T) {
	l := testLab(t)
	payer, payee := account(3), account(4)
	const units = 100
	l.Routes["x402"] = raw(paidRoute{Wallet: rail.Binding{Payer: payer.Hex()}, Payee: payee.Hex(), Limit: units})
	l.Routes["treasury"] = raw(paymentRoute{RPC: "https://chain.test", Wallet: rail.Binding{Payer: account(1).Hex()}})
	l.Routes["payment_witness"] = raw(map[string]string{"rpc": "https://witness.test"})
	original := l.job("x402", "one", purchase{units, digest("screen")}, "authority", "screening")
	nonce := rail.Nonce(original, "x402", payer.Hex())
	tx := topic("paid")
	x := observation{Payee: payee.Hex(), Obligation: original.ID, Units: units, Rail: "x402", Tx: tx}
	events := []logFixture{
		{rail.Token, []string{eth.TransferTopic, eth.AddressTopic(payer.Address), eth.AddressTopic(payee.Address)}, word(units)},
		{rail.Token, []string{topic("AuthorizationUsed(address,bytes32)"), eth.AddressTopic(payer.Address), eth.Hex(nonce[:])}, nil},
	}
	token, _ := eth.ParseAddress(rail.Token)
	domain := eth.DomainSeparator("USD Coin", "2", rail.Chain, token)
	height := topic("finalized")
	ts, used := "0x461", int64(0) // 1121, one second after authorized expiry
	lookups := 0
	rpc := stubRPC(t, func(method string, params []json.RawMessage) (any, error) {
		switch method {
		case "eth_chainId":
			return "0x2105", nil
		case "eth_call":
			var query map[string]string
			if json.Unmarshal(params[0], &query) != nil || query["to"] != rail.Token {
				t.Fatal("asset substitution")
			}
			switch query["data"] {
			case "0x313ce567":
				return eth.Hex(word(6)), nil
			case eth.Hex(sel("DOMAIN_SEPARATOR()")):
				return eth.Hex(domain), nil
			case eth.Hex(join(sel("authorizationState(address,bytes32)"), address(payer.Hex()), nonce[:])):
				var tag map[string]any
				if json.Unmarshal(params[1], &tag) != nil || tag["blockHash"] != height || tag["requireCanonical"] != true {
					t.Fatal("state from another block")
				}
				lookups++
				return eth.Hex(word(used)), nil
			}
			t.Fatal("wrong nonce or wallet")
		case "eth_getBlockByNumber":
			if x.Original != nil {
				if string(params[0]) != `"finalized"` {
					t.Fatal("not finalized")
				}
				return map[string]string{"number": "0x31", "hash": height, "timestamp": ts}, nil
			}
		}
		return canonical(t, tx, 2, events, method, params)
	})
	check := func(roles ...string) (any, error) {
		return observeUsing(l.job("reconcile", "observation", x, roles...), rpc.Client)
	}
	if v, err := check("observer"); err != nil || v.(map[string]any)["status"] != "finalized" {
		t.Fatal(v, err)
	}
	events[1].topics[2] = topic("wrong")
	if _, err := check("observer"); err == nil {
		t.Fatal("wrong nonce")
	}
	x.Tx, x.Original, x.Reservation = "", &original.Request, digest("reserved")
	negative := func() error { _, err := check("observer", "review"); return err }
	if negative() == nil {
		t.Fatal("authorization still live")
	}
	l.now = 1130
	if _, err := check("observer"); err == nil {
		t.Fatal("missing independent review")
	}
	if err := negative(); err != nil || lookups != 2 {
		t.Fatal(err, lookups)
	}
	used = 1
	if negative() == nil {
		t.Fatal("spent authorization treated as unused")
	}
	used, ts = 0, "0x460"
	if negative() == nil {
		t.Fatal("block not after deadline")
	}
	ts = "0x461"
	l.Routes["payment_witness"] = raw(map[string]string{"rpc": "https://chain.test/other"})
	if negative() == nil {
		t.Fatal("same host cannot corroborate")
	}
	l.Routes["payment_witness"] = raw(map[string]string{"rpc": "https://witness.test"})
	x.Original.Proofs[0].Signature = "invalid"
	if negative() == nil {
		t.Fatal("lost original authority")
	}
}
