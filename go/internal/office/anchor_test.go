package office

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"github.com/Coeternal-LLC/director-office/go/internal/store"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/eth"
)

// fakeChain is a JSON-RPC endpoint that accepts transactions and mines them at once.
type fakeChain struct {
	mu          sync.Mutex
	chainID     uint64
	balance     string
	sent        [][]byte
	lose, wrong bool
}

func (f *fakeChain) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     int    `json:"id"`
		Method string `json:"method"`
		Params []any  `json:"params"`
	}
	json.NewDecoder(r.Body).Decode(&req)
	f.mu.Lock()
	defer f.mu.Unlock()
	var result any
	switch req.Method {
	case "eth_chainId":
		result = eth.Quantity(new(big.Int).SetUint64(f.chainID))
	case "eth_estimateGas":
		result = "0x5528" // 21800
	case "eth_getBlockByNumber":
		result = map[string]any{"baseFeePerGas": "0x5f5e10"} // 0.006 gwei
	case "eth_maxPriorityFeePerGas":
		result = "0xf4240"
	case "eth_getBalance":
		result = f.balance
	case "eth_getTransactionCount":
		result = eth.Quantity(new(big.Int).SetUint64(uint64(len(f.sent))))
	case "eth_sendRawTransaction":
		raw, _ := hex.DecodeString(strings.TrimPrefix(req.Params[0].(string), "0x"))
		f.sent = append(f.sent, raw)
		if f.lose {
			w.WriteHeader(502)
			return
		}
		result = eth.Hex(eth.Keccak256(raw))
	case "eth_getTransactionReceipt":
		hash := req.Params[0]
		if f.wrong {
			hash = "0x" + strings.Repeat("e", 64)
		}
		result = map[string]any{"transactionHash": hash, "blockNumber": "0x10", "blockHash": "0x" + strings.Repeat("b", 64),
			"status": "0x1", "gasUsed": "0x5528", "effectiveGasPrice": "0x6acfc0", "l1Fee": "0x3e8"}
	default:
		json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID,
			"error": map[string]any{"code": -32601, "message": "no such method"}})
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
}

func newAnchorOffice(t *testing.T, balance string) (*Office, *fakeChain, *Anchorer) {
	o, _ := newOffice(t, signer(t))
	chain := &fakeChain{chainID: 84532, balance: balance}
	rpc := httptest.NewServer(chain)
	t.Cleanup(rpc.Close)
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/Coeternal-LLC/operator-log/commits/main":
			w.Write([]byte(strings.Repeat("b", 40)))
		case "/repos/Coeternal-LLC/ledger/commits/main":
			w.Write([]byte(strings.Repeat("a", 40)))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(gh.Close)
	acct, err := eth.NewAccount(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	a := &Anchorer{Account: acct, RPC: eth.NewRPC(rpc.URL), ChainID: 84532, GitHub: gh.URL,
		Heads: []string{"Coeternal-LLC/operator-log", "Coeternal-LLC/ledger"}, Interval: time.Hour}
	o.Anchorer = a
	return o, chain, a
}

func TestAnchor(t *testing.T) {
	o, chain, a := newAnchorOffice(t, "0xde0b6b3a7640000") // 1 ETH
	if _, _, why, _ := o.Anchor(false); why != "log is empty" {
		t.Fatalf("empty log: %q", why)
	}
	if _, _, err := o.Decide("rachel", map[string]any{"question": "q", "context": map[string]any{}}); err != nil {
		t.Fatal(err)
	}
	intent, result, why, err := o.Anchor(false)
	if err != nil || why != "" {
		t.Fatalf("anchor: %v %q", err, why)
	}
	if result["outcome"] != "success" || result["amount"] == nil {
		t.Fatalf("result: %v", result)
	}
	// The record names the latest non-anchor entry and both verified repo heads.
	in := intent["input"].(map[string]any)
	if cl := in["company_log"].(map[string]any); cl["seq"] != float64(1) {
		t.Errorf("company_log head: %v", cl)
	}
	heads := in["heads"].([]any)
	if heads[0].(map[string]any)["commit"] != strings.Repeat("b", 40) || heads[1].(map[string]any)["commit"] != strings.Repeat("a", 40) {
		t.Errorf("heads: %v", heads)
	}
	// The transaction is from the anchor account, to itself, carrying prefix + sha256(JCS(record)).
	if len(chain.sent) != 1 {
		t.Fatalf("sent %d transactions", len(chain.sent))
	}
	want, _ := AnchorData(in)
	out := result["output"].(map[string]any)
	if out["data"] != want || intent["reference"] != strings.TrimPrefix(want, eth.Hex([]byte(AnchorPrefix))) {
		t.Errorf("data %v, want %v (reference %v)", out["data"], want, intent["reference"])
	}
	if out["from"] != a.Account.Hex() || out["to"] != a.Account.Hex() {
		t.Errorf("from/to: %v %v", out["from"], out["to"])
	}
	if out["tx_hash"] != eth.Hex(eth.Keccak256(chain.sent[0])) {
		t.Errorf("tx hash %v", out["tx_hash"])
	}
	// Nothing new: no second anchor, even when forced.
	if _, _, why, _ := o.Anchor(true); why != "nothing new since the last anchor" {
		t.Errorf("second anchor: %q", why)
	}
	// New entries, but within the interval: skipped unless forced.
	o.Decide("rachel", map[string]any{"question": "q2", "context": map[string]any{}})
	if _, _, why, _ := o.Anchor(false); !strings.Contains(why, "less than") {
		t.Errorf("interval: %q", why)
	}
	if _, r2, why, err := o.Anchor(true); err != nil || why != "" || r2["outcome"] != "success" {
		t.Errorf("forced anchor: %v %q", err, why)
	}
	if p := entry.VerifyChain(o.Store.All(), false); len(p) > 0 {
		t.Errorf("chain: %v", p)
	}
}

func TestAnchorUnfundedWritesNothing(t *testing.T) {
	o, chain, _ := newAnchorOffice(t, "0x0")
	o.Decide("rachel", map[string]any{"question": "q", "context": map[string]any{}})
	n := o.Store.Len()
	_, _, why, err := o.Anchor(false)
	if err != nil || !strings.HasPrefix(why, "unfunded") || o.Store.Len() != n || len(chain.sent) != 0 {
		t.Errorf("unfunded: %v %q, %d entries, %d sent", err, why, o.Store.Len()-n, len(chain.sent))
	}
	if st := o.Anchorer.Status(); !strings.HasPrefix(st["last_check"].(string), "unfunded") {
		t.Errorf("status: %v", st)
	}
}

func TestRecordHeads(t *testing.T) {
	o, _, _ := newAnchorOffice(t, "0x0") // unfunded: heads are still recorded
	if _, err := o.AttestStartup(evidence(o.Signer.PublicKeys(), "q")); err != nil {
		t.Fatal(err)
	}
	defer func(d time.Duration) { HeadsInterval = d }(HeadsInterval)
	HeadsInterval = time.Hour
	e, why, err := o.RecordHeads()
	if err != nil || e == nil || e["action"] != HeadsAction || e["kind"] != "attestation" {
		t.Fatalf("first record: %v %q %v", e, why, err)
	}
	heads := e["evidence"].(map[string]any)["heads"].([]any)
	if len(heads) != 2 || heads[1].(map[string]any)["commit"] != strings.Repeat("a", 40) {
		t.Fatalf("heads %v", heads)
	}
	if _, why, _ := o.RecordHeads(); !strings.HasPrefix(why, "heads recorded less than") {
		t.Fatalf("second record within the interval: %q", why)
	}
	HeadsInterval = 0
	if _, why, _ := o.RecordHeads(); why != "heads unchanged" {
		t.Fatalf("unchanged heads: %q", why)
	}
	if p := entry.VerifyChain(o.Store.All(), true); len(p) > 0 {
		t.Fatal(p)
	}
}

func TestAnchorUnknownRecoveredWithoutRedispatch(t *testing.T) {
	o, chain, a := newAnchorOffice(t, "0xde0b6b3a7640000")
	if _, err := o.AttestStartup(evidence(o.Signer.PublicKeys(), "q")); err != nil {
		t.Fatal(err)
	}
	chain.lose = true
	intent, result, why, err := o.Anchor(true)
	if err != nil || why != "" || result["outcome"] != "unknown" {
		t.Fatal(err, why, result)
	}
	ev := intent["evidence"].(map[string]any)
	chain.mu.Lock()
	hash := eth.Hex(eth.Keccak256(chain.sent[0]))
	chain.wrong = true
	chain.mu.Unlock()
	if ev["tx_hash"] != hash || ev["nonce"] != 0.0 || byName(Reconcile(o.Store.All(), 999, time.Now()), "unresolved effects").Passed {
		t.Fatal("missing durable identity or unresolved audit finding")
	}
	// Restore the signed prefix at both possible crash cuts.
	for _, count := range []int{2, 3} {
		restart, _ := newOffice(t, o.Signer)
		restart.Anchorer = a
		dir := t.TempDir()
		st, err := store.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range o.Store.All()[:count] {
			if err := st.Append(e); err != nil {
				t.Fatal(err)
			}
		}
		restart.Store, err = store.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		chain.mu.Lock()
		chain.wrong = true
		chain.mu.Unlock()
		if _, _, why, err := restart.Anchor(true); err != nil || why == "" || restart.Store.Len() != count {
			t.Fatal("wrong receipt did not block", why, err)
		}
		chain.mu.Lock()
		chain.wrong = false
		chain.mu.Unlock()
		_, late, why, err := restart.Anchor(true)
		if err != nil || why != "" || late["outcome"] != "success" || late["reference"] != hash {
			t.Fatal("lost late evidence", err, why, late)
		}
		history := restart.Store.All()
		if problems := entry.VerifyChain(history, true); len(problems) > 0 {
			t.Fatal(problems)
		}
		if !byName(Reconcile(history, -1, time.Now()), "unresolved effects").Passed {
			t.Fatal("matching receipt missed")
		}
		if _, _, why, err := restart.Anchor(true); err != nil || why != "nothing new since the last anchor" {
			t.Fatal(why, err)
		}
	}
	chain.mu.Lock()
	defer chain.mu.Unlock()
	if len(chain.sent) != 1 {
		t.Fatal("repeated broadcast")
	}
}

func TestAnchorHeadReadBoundedAndIntervalFirst(t *testing.T) {
	o, chain, a := newAnchorOffice(t, "0xde0b6b3a7640000")
	if _, err := o.AttestStartup(evidence(o.Signer.PublicKeys(), "q")); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch calls.Add(1) {
		case 1:
			http.Error(w, "missing", 404)
		case 2:
			w.Write([]byte(strings.Repeat("z", 40)))
		case 3:
			w.Write([]byte(strings.Repeat("a", 43)))
		default:
			w.Write([]byte(strings.Repeat("a", 11)))
			w.(http.Flusher).Flush()
			w.Write([]byte(strings.Repeat("a", 29) + "\n"))
		}
	}))
	defer server.Close()
	a.GitHub = server.URL
	for i := 0; i < 2; i++ {
		if _, _, why, err := o.Anchor(true); err != nil || why == "" || len(chain.sent) != 0 {
			t.Fatal("partial anchor", why, err)
		}
	}
	if e, why, err := o.RecordHeads(); err != nil || why == "" || e != nil {
		t.Fatal("recorded incomplete heads")
	}
	if e, why, err := o.RecordHeads(); err != nil || why != "" || e == nil {
		t.Fatal("short read", err, why)
	}
	if _, why, err := o.RecordHeads(); err != nil || why == "" || calls.Load() != 5 {
		t.Fatal("contacted provider before interval", err, why, calls.Load())
	}
}
