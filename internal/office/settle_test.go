package office

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/internal/eth"
	"github.com/Coeternal-LLC/director-office/internal/shop"
)

func TestConcurrentCheckoutAndSweepRecoverSubmission(t *testing.T) {
	o, _ := newOffice(t, signer(t))
	account := func(c string) *eth.Account {
		a, err := eth.NewAccount([]byte(strings.Repeat(c, 32)))
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	treasury := account("t")
	token := mustAddr(t, "0x036CbD53842c5426634e7929541eC2318f3dCF7e")
	domain := eth.DomainSeparator("USDC", "2", 84532, token)
	chain := &tokenChain{head: 100, eth: map[[20]byte]int64{treasury.Address: 100000000000000}, token: token, domain: domain, txNonce: map[[20]byte]uint64{}, mined: map[string]string{}, usedNonce: map[string]bool{}}
	// Drop the first broadcast before acceptance. Its private signed bytes must survive a restart.
	var receiptsVisible atomic.Bool
	var drop atomic.Bool
	drop.Store(true)
	rpc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(b))
		var req struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
		}
		json.Unmarshal(b, &req)
		if req.Method == "eth_getTransactionReceipt" && !receiptsVisible.Load() {
			json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": nil})
			return
		}
		if req.Method == "eth_sendRawTransaction" && drop.Swap(false) {
			http.Error(w, "unavailable", 502)
			return
		}
		chain.ServeHTTP(w, r)
	}))
	defer rpc.Close()
	vault, err := shop.NewVault(t.TempDir(), bytes.Repeat([]byte{5}, 32))
	if err != nil {
		t.Fatal(err)
	}
	newShop := func() *Shop {
		return &Shop{Office: o, RPC: eth.NewRPC(rpc.URL), Treasury: treasury, Token: token, TokenName: "USDC", ChainID: 84532, DomainSeparator: domain, Vault: vault, PayRoot: bytes.Repeat([]byte{3}, 32)}
	}
	s := newShop()
	const count = 4
	var ids []string
	var auths []*eth.TransferAuthorization
	for i := 0; i <= count; i++ {
		id := fmt.Sprintf("%016x", i+1)
		acct, err := s.orderAccount(id)
		if err != nil {
			t.Fatal(err)
		}
		expiry := time.Now().Add(time.Hour)
		e, err := o.append(map[string]any{"kind": "intent", "action": shop.OrderAction, "role": "service", "operation": "create", "outcome": "pending", "input": map[string]any{"order_id": id, "product": map[string]any{"id": fmt.Sprintf("sku-%d", i)}, "expires_at": expiry.UTC().Format(time.RFC3339), "pay": map[string]any{"to": acct.Hex(), "amount_base_units": "1000000"}}})
		if err != nil {
			t.Fatal(err)
		}
		if i == count {
			chain.pay(acct.Hex(), 1000000, 100)
			_, err = o.append(map[string]any{"kind": "result", "action": shop.OrderAction, "role": "service", "operation": "create", "outcome": "success", "refers_to": map[string]any{"seq": e["seq"], "relation": "completes"}})
			if err != nil {
				t.Fatal(err)
			}
			break
		}
		buyer := account(string(rune(65 + i)))
		chain.pay(buyer.Hex(), 1000000, 100)
		a := &eth.TransferAuthorization{From: buyer.Address, To: acct.Address, Value: big.NewInt(1000000), Nonce: OrderNonce(id), ValidAfter: new(big.Int), ValidBefore: big.NewInt(time.Now().Unix() + 240)}
		if err := buyer.SignTransferAuthorization(a, domain); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
		auths = append(auths, a)
	}

	if _, err = s.SettleOrder(ids[1], auths[0]); err == nil {
		t.Fatal("accepted authorization for a different order")
	}
	first, err := s.SettleOrder(ids[0], auths[0])
	if first == "" || err == nil {
		t.Fatal("expected uncertain broadcast", first, err)
	}
	s = newShop()
	var wg sync.WaitGroup
	for i := range ids {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			h, err := s.SettleOrder(ids[i], auths[i])
			if err != nil || (i == 0 && h != first) {
				t.Errorf("checkout %d: %s %v", i, h, err)
			}
		}(i)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := s.Sweep(); err != nil {
			t.Error(err)
		}
	}()
	wg.Wait()
	// The relay accepted all submissions while receipts were unavailable. A retry
	// after acceptance must recover the same hash even if the caller saw no reply.
	h, err := s.SettleOrder(ids[0], auths[0])
	if h != first || err != nil {
		t.Fatal("pending retry", h, err)
	}
	receiptsVisible.Store(true)
	if err := s.Sweep(); err != nil {
		t.Fatal(err)
	}
	history := s.treasuryHistory()
	if len(history) != count+1 {
		t.Fatalf("signed %d transactions", len(history))
	}
	for i, tx := range history {
		if tx.nonce != uint64(i) {
			t.Fatalf("unexpected nonce %d at %d", tx.nonce, i)
		}
	}
	for _, a := range auths {
		if chain.tokenBalance(a.To) != 1000000 {
			t.Fatal("missing or duplicate payment")
		}
	}
	if chain.tokenBalance(treasury.Address) != 1000000 {
		t.Fatal("missing sweep")
	}
}
