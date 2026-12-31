package treasury

import (
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/action"
	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
	"github.com/Coeternal-LLC/director-office/go/internal/treasury/rail"
)

type engine func(string, []json.RawMessage) (any, error)

func stubRPC(t *testing.T, f engine) rail.RPC {
	t.Helper()
	return rail.RPC{URL: "https://chain.test", Client: &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
		var q struct {
			Method string
			Params []json.RawMessage
		}
		if json.NewDecoder(r.Body).Decode(&q) != nil {
			t.Fatal("unreadable request")
		}
		v, err := f(q.Method, q.Params)
		if err != nil {
			return nil, err
		}
		return reply(200, map[string]any{"id": 1, "jsonrpc": "2.0", "result": v}), nil
	})}}
}
func TestBridgePinnedETHAndAmbiguousSubmission(t *testing.T) {
	l := testLab(t)
	source := account(1)
	code := e.SHA([]byte{1})
	p := bridgeRoute{"crossing", source.Hex(), account(2).Hex(), account(3).Hex(), digest("ownership"), "https://l1.test", "https://l2.test", code, code, 300000, 500000, 50000, 100000}
	l.Routes["bridge"] = raw(p)
	to, _ := eth.ParseAddress(passer)
	tx := &eth.Tx{ChainID: 8453, Nonce: 1, MaxPriorityFeePerGas: big.NewInt(1), MaxFeePerGas: big.NewInt(2), Gas: 200000, To: to, Value: big.NewInt(p.Wei), Data: p.initData()}
	b, h, err := source.Sign(tx)
	if err != nil || b[len(b)-66] != 0xa0 || b[len(b)-33] != 0xa0 {
		t.Fatal("unexpected signature fixture", err)
	}
	sig := &envelope{Gas: 200000, Fee: 2, Tip: 1, Nonce: 1, V: int64(b[len(b)-67] & 1), R: eth.Hex(b[len(b)-65 : len(b)-33]), S: eth.Hex(b[len(b)-32:]), Hash: eth.Hex(h)}
	x := crossing{Stage: "initiate", Clearance: digest("clear"), Tx: sig}
	plan := func(stage string, roles ...string) any {
		body := x
		body.Stage = stage
		j := l.job("bridge", p.ID, body, append([]string{"authority", "review", "observer"}, roles...)...)
		j.Run = func(p action.Plan, _ func(string) (any, error)) (any, error) { return p, nil }
		v, err := bridge(j)
		if err != nil {
			return nil
		}
		return v
	}
	first := plan("initiate").(action.Plan)
	if first.Key != plan("force", "forced_inclusion").(action.Plan).Key || plan("force") != nil || first.Amount != 800000 {
		t.Fatal("route switching")
	}
	attempts := 0
	chain := func(id string) rail.RPC {
		return stubRPC(t, func(m string, params []json.RawMessage) (any, error) {
			switch m {
			case "eth_chainId":
				return id, nil
			case "eth_getCode":
				if string(params[0]) == string(raw(passer)) || string(params[0]) == string(raw(portal)) {
					return "0x01", nil
				}
				return "0x", nil
			case "eth_getTransactionCount":
				return "0x1", nil
			case "eth_getBalance":
				return "0xc3500", nil
			case "eth_call":
				return "0x", nil
			case "eth_sendRawTransaction":
				if string(params[0]) != string(raw(eth.Hex(b))) {
					t.Fatal("wrong transaction")
				}
				attempts++
				return nil, io.ErrUnexpectedEOF
			default:
				t.Fatal(m)
				return nil, nil
			}
		})
	}
	j := l.job("bridge", p.ID, x, "authority", "review", "observer")
	run := func() error { _, err := p.process(j, p.ID, x, chain("0x1"), chain("0x2105")); return err }
	if run() != e.Uncertain || attempts != 1 {
		t.Fatal("lost reply", attempts)
	}
	p.Target = account(4).Hex()
	if run() == nil || attempts != 1 {
		t.Fatal("substituted recipient")
	}
}

type logFixture struct {
	contract string
	topics   []string
	body     []byte
}

func canonical(t *testing.T, tx string, n int, events []logFixture, m string, params []json.RawMessage) (any, error) {
	t.Helper()
	tag := fmt.Sprintf("0x%x", n)
	hash := "0x" + digest(tag)
	switch m {
	case "eth_getBlockByNumber":
		if string(params[0]) == string(raw("finalized")) {
			return map[string]any{"number": "0x30", "hash": "0x" + digest("head")}, nil
		}
		var number string
		if json.Unmarshal(params[0], &number) != nil {
			t.Fatal(m)
		}
		return map[string]any{"number": number, "hash": "0x" + digest(number)}, nil
	case "eth_getTransactionReceipt":
		if string(params[0]) != string(raw(tx)) {
			t.Fatal("receipt for wrong tx")
		}
		var logs []any
		for i, v := range events {
			logs = append(logs, map[string]any{"transactionHash": tx, "blockNumber": tag, "blockHash": hash, "address": v.contract, "topics": v.topics, "data": eth.Hex(v.body), "logIndex": fmt.Sprintf("0x%x", i)})
		}
		return map[string]any{"transactionHash": tx, "blockNumber": tag, "blockHash": hash, "status": "0x1", "logs": logs}, nil
	default:
		t.Fatal(m)
		return nil, nil
	}
}
func topic(s string) string { return eth.Hex(eth.Keccak256([]byte(s))) }
func TestBridgeFinalityRejectsFailedInnerAndMissingCredit(t *testing.T) {
	l := testLab(t)
	p := bridgeRoute{Source: account(1).Hex(), Target: account(2).Hex(), Relayer: account(3).Hex(), Wei: 5, Forward: 50000}
	x := crossing{Stage: "verify", Base: topic("base"), Nonce: topic("nonce"), Proved: topic("proof"), Final: topic("final")}
	inner := join(unhex(x.Nonce), address(p.Source), address(p.Target), word(p.Wei), word(p.Forward), word(192), word(0))
	hash := eth.Keccak256(inner)
	h, from, to, by := eth.Hex(hash), eth.Hex(address(p.Source)), eth.Hex(address(p.Target)), eth.Hex(address(p.Relayer))
	ok, credit := int64(1), true
	balance := "0xa"
	rpc := stubRPC(t, func(m string, ps []json.RawMessage) (any, error) {
		switch m {
		case "eth_call":
			return eth.Hex(word(1)), nil
		case "eth_getCode":
			return "0x", nil
		case "eth_getBalance":
			if credit && string(ps[1]) == string(raw("0x3")) {
				return balance, nil
			}
			return "0x5", nil
		}
		switch string(ps[0]) {
		case string(raw(x.Base)):
			return canonical(t, x.Base, 1, []logFixture{{passer, []string{topic("MessagePassed(uint256,address,address,uint256,uint256,bytes,bytes32)"), x.Nonce, from, to},
				join(word(5), word(p.Forward), word(128), hash, word(0))}}, m, ps)
		case string(raw(x.Proved)):
			return canonical(t, x.Proved, 2, []logFixture{
				{portal, []string{topic("WithdrawalProven(bytes32,address,address)"), h, from, to}, nil},
				{portal, []string{topic("WithdrawalProvenExtension1(bytes32,address)"), h, by}, nil}}, m, ps)
		default:
			return canonical(t, x.Final, 3, []logFixture{{portal, []string{topic("WithdrawalFinalized(bytes32,bool)"), h}, word(ok)}}, m, ps)
		}
	})
	run := func() error { _, err := p.checkEvidence(l.job("bridge", "cross", x), x, inner, rpc, rpc); return err }
	if err := run(); err != nil {
		t.Fatal(err)
	}
	balance = "0xb"
	if run() == nil {
		t.Fatal("unaccounted additional credit")
	}
	x.Surplus = &surplus{Units: 1, Record: digest("other credit")}
	if err := run(); err != nil {
		t.Fatal(err)
	}
	x.Surplus = nil
	balance = "0xa"
	ok = 0
	if run() == nil {
		t.Fatal("failed inner transaction")
	}
	ok, credit = 1, false
	if run() == nil {
		t.Fatal("missing destination credit")
	}
}
