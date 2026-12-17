package office

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	"github.com/Coeternal-LLC/director-office/go/internal/shop"
	"github.com/Coeternal-LLC/director-office/go/internal/tools"
	"github.com/Coeternal-LLC/director-office/go/internal/toolsets/certificate"
)

// tokenChain is a JSON-RPC endpoint with one ERC-20 token's Transfer logs; like Base's public
// endpoint, it refuses eth_getLogs over more than 200 blocks.
type tokenChain struct {
	mu        sync.Mutex
	head      uint64
	transfers []transfer
	calls     int
	// For sweeps: ETH balances, used EIP-3009 nonces, mined transactions, the token's domain.
	eth       map[[20]byte]int64
	usedNonce map[string]bool
	mined     map[string]string // tx hash -> status
	minedAt   map[string]uint64 // tx hash -> block; noted when sent or first asked for
	domain    []byte
	token     [20]byte
	txNonce   map[[20]byte]uint64
	baseFee   int64 // 0: 1000 wei
	strict    bool  // mine only what offers the base fee and has the sender's next number
}

func (c *tokenChain) base() int64 {
	if c.baseFee == 0 {
		return 1000
	}
	return c.baseFee
}

func (c *tokenChain) tokenBalance(a [20]byte) int64 {
	var n int64
	for _, t := range c.transfers {
		if t.to == a {
			n += t.amount
		}
		if t.from == a {
			n -= t.amount
		}
	}
	return n
}

func (c *tokenChain) blockOf(tx string) uint64 {
	if c.minedAt == nil {
		c.minedAt = map[string]uint64{}
	}
	if _, ok := c.minedAt[tx]; !ok {
		c.minedAt[tx] = c.head
	}
	return c.minedAt[tx]
}

// drop takes a transaction out of the chain, as when its block is replaced by one without it.
func (c *tokenChain) drop(tx string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.mined, tx)
	delete(c.minedAt, tx)
	var kept []transfer
	for _, t := range c.transfers {
		if t.tx != tx {
			kept = append(kept, t)
		}
	}
	c.transfers, c.usedNonce, c.txNonce = kept, map[string]bool{}, map[[20]byte]uint64{}
}

func sel(sig string) string { return eth.Hex(eth.Keccak256([]byte(sig))[:4]) }

type transfer struct {
	from, to [20]byte
	amount   int64
	block    uint64
	tx       string
}

func (c *tokenChain) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     int    `json:"id"`
		Method string `json:"method"`
		Params []any  `json:"params"`
	}
	json.NewDecoder(r.Body).Decode(&req)
	c.mu.Lock()
	defer c.mu.Unlock()
	reply := func(result any) {
		json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}
	switch req.Method {
	case "eth_chainId":
		reply("0x14a34")
	case "eth_blockNumber":
		reply(eth.Quantity(new(big.Int).SetUint64(c.head)))
	case "eth_getLogs":
		c.calls++
		f := req.Params[0].(map[string]any)
		from, _ := eth.ParseQuantity(f["fromBlock"].(string))
		to, _ := eth.ParseQuantity(f["toBlock"].(string))
		if to.Uint64()-from.Uint64() >= 200 {
			json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID,
				"error": map[string]any{"code": -32614, "message": "eth_getLogs is limited to a 200 range"}})
			return
		}
		topics := f["topics"].([]any)
		want := map[string]bool{}
		for _, t := range topics[2].([]any) {
			want[t.(string)] = true
		}
		var out []any
		for i, t := range c.transfers {
			if t.block < from.Uint64() || t.block > to.Uint64() || !want[eth.AddressTopic(t.to)] {
				continue
			}
			out = append(out, map[string]any{"address": f["address"], "topics": []any{eth.TransferTopic,
				eth.AddressTopic(t.from), eth.AddressTopic(t.to)},
				"data":        eth.Quantity(big.NewInt(t.amount)),
				"blockNumber": eth.Quantity(new(big.Int).SetUint64(t.block)), "transactionHash": t.tx,
				"logIndex": fmt.Sprintf("0x%x", i), "removed": false})
		}
		reply(out)
	case "eth_call":
		call := req.Params[0].(map[string]any)
		data, _ := hex.DecodeString(strings.TrimPrefix(call["data"].(string), "0x"))
		word := func(i int) []byte { return data[4+32*i : 4+32*(i+1)] }
		switch eth.Hex(data[:4]) {
		case sel("balanceOf(address)"):
			var a [20]byte
			copy(a[:], word(0)[12:])
			reply(eth.Hex(new(big.Int).SetInt64(c.tokenBalance(a)).FillBytes(make([]byte, 32))))
		case sel("authorizationState(address,bytes32)"):
			used := c.usedNonce[eth.Hex(word(0))+eth.Hex(word(1))]
			out := make([]byte, 32)
			if used {
				out[31] = 1
			}
			reply(eth.Hex(out))
		case sel("DOMAIN_SEPARATOR()"):
			reply(eth.Hex(c.domain))
		}
	case "eth_getBalance":
		a, _ := eth.ParseAddress(req.Params[0].(string))
		reply(eth.Quantity(big.NewInt(c.eth[a])))
	case "eth_maxPriorityFeePerGas":
		reply("0x3e8")
	case "eth_getBlockByNumber":
		reply(map[string]any{"baseFeePerGas": eth.Quantity(big.NewInt(c.base()))})
	case "eth_estimateGas":
		reply("0x15f90")
	case "eth_getTransactionCount":
		a, _ := eth.ParseAddress(req.Params[0].(string))
		reply(eth.Quantity(new(big.Int).SetUint64(c.txNonce[a])))
	case "eth_sendRawTransaction":
		raw, _ := hex.DecodeString(strings.TrimPrefix(req.Params[0].(string), "0x"))
		fail := func(msg string) {
			json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32000, "message": msg}})
		}
		tx, sender, err := eth.DecodeTx(raw)
		if err != nil || tx.To != c.token {
			fail("bad transaction")
			return
		}
		ta, err := eth.ParseTransferAuthorization(tx.Data)
		if err != nil {
			fail(err.Error())
			return
		}
		signer, err := ta.Signer(c.domain)
		key := eth.Hex(word32(ta.From)) + eth.Hex(ta.Nonce[:])
		switch {
		case err != nil || signer != ta.From:
			fail("FiatTokenV2: invalid signature")
			return
		case c.usedNonce[key]:
			fail("FiatTokenV2: authorization is used or canceled")
			return
		case c.tokenBalance(ta.From) < ta.Value.Int64():
			fail("ERC20: transfer amount exceeds balance")
			return
		case c.eth[sender] < 1:
			fail("insufficient funds for gas")
			return
		case c.strict && (tx.Nonce != c.txNonce[sender] || tx.MaxFeePerGas.Int64() < c.base()):
			reply(eth.Hex(eth.Keccak256(raw))) // taken, but in no block
			return
		}
		c.usedNonce[key] = true
		c.txNonce[sender]++
		c.head++
		h := eth.Hex(eth.Keccak256(raw))
		c.transfers = append(c.transfers, transfer{from: ta.From, to: ta.To, amount: ta.Value.Int64(), block: c.head, tx: h})
		c.mined[h] = "0x1"
		c.blockOf(h)
		reply(h)
	case "eth_getTransactionReceipt":
		h := req.Params[0].(string)
		if st, ok := c.mined[h]; ok {
			reply(map[string]any{"transactionHash": h, "blockNumber": eth.Quantity(new(big.Int).SetUint64(c.blockOf(h))),
				"status": st, "gasUsed": "0x15f90", "effectiveGasPrice": "0x7d0"})
			return
		}
		reply(nil)
	default:
		json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID,
			"error": map[string]any{"code": -32601, "message": "no such method"}})
	}
}

func word32(a [20]byte) []byte { return append(make([]byte, 12), a[:]...) }

func (c *tokenChain) pay(to string, amount int64, block uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	a, _ := eth.ParseAddress(to)
	buyer, _ := eth.ParseAddress("0x00000000000000000000000000000000000b0b01")
	c.transfers = append(c.transfers, transfer{from: buyer, to: a, amount: amount, block: block,
		tx: fmt.Sprintf("0x%064x", len(c.transfers)+1)})
}

func (c *tokenChain) setHead(h uint64) { c.mu.Lock(); c.head = h; c.mu.Unlock() }

type storeLog struct{ o *Office }

func (s storeLog) All() []entry.Entry { return s.o.Store.All() }

// TestCertificateSlice runs the whole path: the Director authorizes a certificate product, the
// manager creates it (after one refused attempt that does not match), a buyer orders with a
// private inscription, pays in two parts, and the office issues the certificate.
func TestCertificateSlice(t *testing.T) {
	o, _ := newOffice(t, signer(t))
	o.Model = &fakeModel{answers: []string{"DECISION: authorize\nA fine first product.", "DECISION: decline\nNo."}}
	if _, err := o.AttestStartup(evidence(signer(t).PublicKeys(), "")); err != nil {
		t.Fatal(err)
	}
	proposal := map[string]any{"kind": "certificate", "title": "Witness", "description": "You saw it first.",
		"price_cents": 100, "max_supply": 2}
	_, auth, err := o.Decide("claude", map[string]any{"question": "Authorize this product? Answer DECISION: authorize or DECISION: decline.",
		"context": map[string]any{shop.ProposalKey: proposal}})
	if err != nil || Decision(auth) != "authorize" || shop.Decision(auth) != "authorize" {
		t.Fatalf("authorization: %v %v", err, auth["output"])
	}
	authSeq, _ := entry.Int(auth["seq"])
	_, declined, _ := o.Decide("claude", map[string]any{"question": "Authorize?", "context": map[string]any{shop.ProposalKey: proposal}})
	declSeq, _ := entry.Int(declined["seq"])

	cert := &certificate.Toolset{}
	cert.UseLog(storeLog{o})
	// The manager has set the certificate price limit (a shop limit) to $1.00.
	limIn := map[string]any{"tool": "set_shop_limit"}
	limRef, _ := jcs.Hash(limIn)
	li, _ := o.append(map[string]any{"kind": "intent", "operation": "configure", "action": "manager tool: set_shop_limit",
		"role": "manager", "system": "office", "outcome": "pending", "input": limIn, "reference": limRef})
	if _, err := o.append(map[string]any{"kind": "result", "operation": "configure", "action": "manager tool: set_shop_limit",
		"role": "manager", "system": "office", "outcome": "success", "refers_to": map[string]any{"seq": li["seq"], "relation": "completes"},
		"output": map[string]any{"result": map[string]any{"name": "certificate_max_price_cents", "cents": 100}}}); err != nil {
		t.Fatal(err)
	}
	brief := filepath.Join(t.TempDir(), "MANAGER_BRIEF.md")
	os.WriteFile(brief, []byte("Do the task."), 0o644)
	mc, _ := scriptedModel(t, []map[string]any{
		{"role": "assistant", "content": nil, "tool_calls": []any{
			toolCall("c0", "read_authorization", fmt.Sprintf(`{"authorization_seq":%d}`, authSeq))}},
		{"role": "assistant", "content": nil, "tool_calls": []any{
			toolCall("c1", "create_certificate_product", fmt.Sprintf(`{"authorization_seq":%d,"title":"Witness","price_cents":50,"max_supply":2}`, authSeq)),
			toolCall("c2", "create_certificate_product", fmt.Sprintf(`{"authorization_seq":%d,"title":"Witness","price_cents":100,"max_supply":2}`, declSeq)),
			toolCall("c3", "create_certificate_product", fmt.Sprintf(`{"authorization_seq":%d,"title":"Witness","price_cents":100,"max_supply":2}`, authSeq))}},
		{"role": "assistant", "content": nil, "tool_calls": []any{
			toolCall("c4", "create_certificate_product", fmt.Sprintf(`{"authorization_seq":%d,"title":"Witness","price_cents":100,"max_supply":2}`, authSeq))}},
		{"role": "assistant", "content": "Created the Witness certificate."},
	})
	o.Manager = &Manager{Model: mc, Toolsets: []tools.Toolset{cert}, BriefPath: brief, MaxSteps: 6}
	permitAll(t, o)
	if _, res, err := o.ManagerTask("claude", "Create the authorized product.", map[string]any{}); err != nil || res["outcome"] != "success" {
		t.Fatalf("manager: %v %v", err, res)
	}
	for _, e := range o.Store.All() {
		if e["action"] == "manager tool: read_authorization" && e["kind"] == "result" {
			res := e["output"].(map[string]any)["result"].(map[string]any)
			if e["outcome"] != "success" || res["proposal"].(map[string]any)["title"] != "Witness" ||
				res["shop_notice"].(map[string]any)["text"] != shop.Notice {
				t.Fatalf("read_authorization: %v", e["output"])
			}
		}
	}
	var outcomes []string
	for _, e := range o.Store.All() {
		if e["action"] == shop.ProductAction && e["kind"] == "result" {
			outcomes = append(outcomes, entry.Str(e["outcome"]))
		}
	}
	if strings.Join(outcomes, " ") != "failure failure success failure" {
		t.Fatalf("create attempts: %v (want price mismatch, declined, created, reused refused)", outcomes)
	}
	products := shop.Products(o.Store.All())
	if len(products) != 1 {
		t.Fatalf("products %v", products)
	}
	var p shop.Product
	for _, x := range products {
		p = x
	}
	if p.PriceCents != 100 || p.MaxSupply != 2 || p.Description != "You saw it first." || p.AuthorizationSeq != int64(authSeq) {
		t.Fatalf("product %+v", p)
	}

	chain := &tokenChain{head: 1000, eth: map[[20]byte]int64{}, usedNonce: map[string]bool{}, mined: map[string]string{},
		txNonce: map[[20]byte]uint64{}}
	rpc := httptest.NewServer(chain)
	t.Cleanup(rpc.Close)
	vault, err := shop.NewVault(filepath.Join(t.TempDir(), "private"), []byte(strings.Repeat("v", 32)))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 5, 20, 0, 0, 0, time.UTC)
	token, _ := eth.ParseAddress("0x036CbD53842c5426634e7929541eC2318f3dCF7e")
	chain.token, chain.domain = token, eth.DomainSeparator("USDC", "2", 84532, token)
	s := &Shop{Office: o, RPC: eth.NewRPC(rpc.URL), ChainID: 84532, Token: token, TokenName: "USDC",
		PayRoot: []byte(strings.Repeat("p", 32)), Vault: vault, Confirmations: 3, TTL: time.Hour, MaxOpen: 5,
		Now: func() time.Time { return now }}

	if _, _, err := s.PlaceOrder(p.ID, ""); err == nil {
		t.Fatal("empty inscription accepted")
	}
	if _, _, err := s.PlaceOrder("cert-nope", "hi"); err == nil {
		t.Fatal("unknown product accepted")
	}
	secret := "For Ada, who saw it first"
	view, statusToken, err := s.PlaceOrder(p.ID, secret)
	if err != nil {
		t.Fatal(err)
	}
	pay := view["pay"].(map[string]any)
	if pay["amount_base_units"] != "1000000" || pay["amount"] != "1.00 USDC" {
		t.Fatalf("pay %v", pay)
	}
	// A second order reserves the last one; a third is sold out.
	view2, _, err := s.PlaceOrder(p.ID, "another")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.PlaceOrder(p.ID, "third"); err == nil || !strings.Contains(err.Error(), "sold out") {
		t.Fatalf("third order: %v", err)
	}
	if view2["pay"].(map[string]any)["to"] == pay["to"] {
		t.Fatal("two orders share an address")
	}

	// Paid in two parts, the first not enough; then the chain moves on 450 blocks, so the
	// watcher has to scan in several ranges.
	chain.pay(pay["to"].(string), 600000, 1001)
	chain.setHead(1003) // block 1001 is not yet 3 deep
	if err := s.Watch(30); err != nil {
		t.Fatal(err)
	}
	chain.pay(pay["to"].(string), 400000, 1400)
	chain.setHead(1450)
	if err := s.Watch(30); err != nil {
		t.Fatal(err)
	}
	got, err := s.Order(view["order_id"].(string), "")
	if err != nil || got["status"] != "issued" {
		t.Fatalf("order %v %v", got, err)
	}
	c := got["certificate"].(map[string]any)
	if c["serial"] != 1.0 || c["holder"] != addressFromTopic(eth.AddressTopic(mustAddr(t, "0x00000000000000000000000000000000000b0b01"))) ||
		len(c["payment"].(map[string]any)["transfers"].([]any)) != 2 ||
		c["payment"].(map[string]any)["amount"] != "1.00 USDC" || c["format"] != shop.CertificateFormat || c["notice"] != shop.Notice {
		t.Fatalf("certificate %v", c)
	}
	if chain.calls < 3 {
		t.Fatalf("expected chunked log scans, got %d calls", chain.calls)
	}
	// The inscription is in the private record, readable with the token, and nowhere in the log.
	if _, err := s.Order(view["order_id"].(string), "wrong"); err == nil {
		t.Fatal("wrong token accepted")
	}
	mine, err := s.Order(view["order_id"].(string), statusToken)
	if err != nil || mine["inscription"] != secret {
		t.Fatalf("own order %v %v", mine, err)
	}
	raw, _ := os.ReadFile(filepath.Join(filepath.Dir(o.CharterPath), "data", "entries.jsonl"))
	if strings.Contains(string(raw), secret) || strings.Contains(string(raw), "who saw it first") {
		t.Fatal("inscription leaked into the public log")
	}
	if !strings.Contains(string(raw), vault.Commit(view["order_id"].(string), "inscription", secret)) {
		t.Fatal("commitment missing from the log")
	}

	// Sweeping: off without a treasury; with one but no gas, it waits; funded, it moves the payment
	// once, and a second pass does nothing.
	if err := s.Sweep(); err != nil {
		t.Fatal(err)
	}
	treasury, _ := eth.NewAccount([]byte(strings.Repeat("t", 32)))
	s.Treasury, s.DomainSeparator = treasury, chain.domain
	orderAddr := mustAddr(t, pay["to"].(string))
	if err := s.Sweep(); err != nil || chain.tokenBalance(orderAddr) != 1000000 {
		t.Fatalf("swept without gas: %v", err)
	}
	if note, _ := s.Describe()["treasury"].(map[string]any)["note"].(string); !strings.Contains(note, "unfunded") {
		t.Fatalf("treasury note %q", note)
	}
	chain.mu.Lock()
	chain.eth[treasury.Address] = 1e18
	chain.mu.Unlock()
	if err := s.Sweep(); err != nil {
		t.Fatal(err)
	}
	if chain.tokenBalance(orderAddr) != 0 || chain.tokenBalance(treasury.Address) != 1000000 {
		t.Fatalf("after sweep: order %d, treasury %d", chain.tokenBalance(orderAddr), chain.tokenBalance(treasury.Address))
	}
	if err := s.Sweep(); err != nil {
		t.Fatal(err)
	}
	var sweepEntries []string
	for _, e := range o.Store.All() {
		if e["action"] == SweepAction {
			sweepEntries = append(sweepEntries, entry.Str(e["kind"])+" "+entry.Str(e["outcome"]))
			if e["kind"] == "intent" {
				if e["input"].(map[string]any)["to"] != treasury.Hex() {
					t.Fatalf("sweep to %v", e["input"])
				}
			}
		}
	}
	if strings.Join(sweepEntries, ", ") != "intent pending, result success" {
		t.Fatalf("sweep entries: %v", sweepEntries)
	}

	// The unpaid order expires only once the grace in the payment rule has passed, and the
	// order view carries the rule.
	if view2["payment_rule"] != shop.PaymentRule() {
		t.Fatalf("order view without the payment rule: %v", view2)
	}
	deadline, err := time.Parse(time.RFC3339, view2["expires_at"].(string))
	if err != nil {
		t.Fatal(err)
	}
	now = deadline.Add(shop.ExpiryGrace - time.Second)
	if err := s.Watch(30); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Order(view2["order_id"].(string), ""); got["status"] != "awaiting payment" || got["payment_rule"] != shop.PaymentRule() {
		t.Fatalf("expired inside the grace: %v", got)
	}
	now = deadline.Add(shop.ExpiryGrace + time.Second)
	if err := s.Watch(30); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Order(view2["order_id"].(string), ""); got["status"] != "expired" {
		t.Fatalf("second order %v", got["status"])
	}
	// With one sold and none reserved, one is available again.
	if v := s.Products()[0].(map[string]any); v["sold"] != 1 || v["available"] != int64(1) {
		t.Fatalf("product view %v", v)
	}
	// The manager delists it: no new orders, and a second delist is refused.
	delist := func(id string) error {
		_, err := cert.Run(tools.Call{Name: "delist_certificate_product", Args: map[string]any{"product_id": id, "reason": "test over"}})
		return err
	}
	if err := delist("cert-nope"); err == nil {
		t.Fatal("delisted an unknown product")
	}
	r, err := cert.Run(tools.Call{Name: "delist_certificate_product", Args: map[string]any{"product_id": p.ID, "reason": "test over"}})
	if err != nil {
		t.Fatal(err)
	}
	in, err := o.append(map[string]any{"kind": "intent", "operation": "update", "action": shop.DelistAction, "role": "manager",
		"system": "company shop (testnet)", "via": "director-office", "outcome": "pending"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.append(map[string]any{"kind": "result", "operation": "update", "action": shop.DelistAction, "role": "manager",
		"system": "company shop (testnet)", "via": "director-office", "outcome": "success",
		"refers_to": map[string]any{"seq": in["seq"], "relation": "completes"}, "output": map[string]any{"result": r.Output}}); err != nil {
		t.Fatal(err)
	}
	if err := delist(p.ID); err == nil {
		t.Fatal("delisted twice")
	}
	if _, _, err := s.PlaceOrder(p.ID, "after delisting"); err == nil {
		t.Fatal("ordered a delisted product")
	}
	if v := s.Products()[0].(map[string]any); v["listed"] != false || v["available"] != int64(0) {
		t.Fatalf("delisted view %v", v)
	}
	if problems := entry.VerifyChain(o.Store.All(), true); len(problems) > 0 {
		t.Fatalf("chain: %v", problems)
	}
}

func TestDecisionRulesAgree(t *testing.T) {
	for _, content := range []string{"DECISION: authorize", "**DECISION: Authorize.**", "x\n`DECISION: decline`", "no decision", ""} {
		e := entry.Entry{"output": map[string]any{"content": content}}
		if Decision(e) != shop.Decision(e) {
			t.Fatalf("%q: office %q, shop %q", content, Decision(e), shop.Decision(e))
		}
	}
}

func mustAddr(t *testing.T, s string) [20]byte {
	a, err := eth.ParseAddress(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}
