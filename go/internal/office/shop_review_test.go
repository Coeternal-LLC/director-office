package office

import (
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	"github.com/Coeternal-LLC/director-office/go/internal/shop"
)

func TestWalletWatcher(t *testing.T) {
	for _, tc := range []struct {
		name         string
		amount       int64
		hide         bool
		wait         time.Duration
		want, review string
	}{
		{"matching missing history", 1000000, true, time.Hour, "awaiting payment", ""},
		{"late confirmed payment", 1000000, false, time.Hour, "issued", ""},
		{"exact deadline grace", 0, false, 0, "awaiting payment", ""},
		{"empty expired", 0, false, time.Second, "expired", ""},
		{"small unconfirmed", 1, true, time.Second, "awaiting payment", ""},
		{"dust expires", 1, true, shop.PartialWait, "expired", ""},
		{"partial deposit", 300000, false, time.Second, "expired", "300000"},
		{"partial hidden", 400000, true, shop.PartialWait, "expired", "400000"},
		{"overpayment", 1010000, false, time.Second, "issued", "10000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			type obj = map[string]any
			o, _ := newOffice(t, nil)
			product := obj{"id": "cert-one", "authorization_seq": 0, "price_cents": 100, "max_supply": 2, "title": "Test"}
			in, err := o.append(obj{"kind": "intent", "action": shop.ProductAction, "operation": "create", "role": "manager", "outcome": "pending"})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := o.append(obj{"kind": "result", "role": "manager", "operation": "create", "refers_to": obj{"seq": in["seq"], "relation": "completes"}, "action": shop.ProductAction, "outcome": "success", "output": obj{"result": obj{"product": product}}}); err != nil {
				t.Fatal(err)
			}
			chain := &tokenChain{head: 100, token: [20]byte{1}, eth: map[[20]byte]int64{}, txNonce: map[[20]byte]uint64{}, mined: map[string]string{}, usedNonce: map[string]bool{}, hideLogs: tc.hide, dropSend: true}
			server := httptest.NewServer(chain)
			defer server.Close()
			vault, err := shop.NewVault(filepath.Join(t.TempDir(), "orders"), []byte(strings.Repeat("v", 32)))
			if err != nil {
				t.Fatal(err)
			}
			now := time.Unix(1800000000, 0)
			s := &Shop{Office: o, Token: chain.token, TokenName: "USDC", ChainID: 84532, Confirmations: 3, MaxOpen: 3, PayRoot: []byte(strings.Repeat("p", 32)), Vault: vault, TTL: time.Hour, Now: func() time.Time { return now }, RPC: eth.NewRPC(server.URL)}
			v, _, err := s.PlaceOrder("cert-one", "private")
			if err != nil {
				t.Fatal(err)
			}
			to := v["pay"].(obj)["to"].(string)
			id := v["order_id"].(string)
			if tc.amount > 0 {
				chain.pay(to, tc.amount, 101)
			}
			chain.setHead(110)
			now = now.Add(time.Hour + shop.ExpiryGrace + tc.wait)
			get := func(want string) obj {
				t.Helper()
				if err := s.Watch(5); err != nil {
					t.Fatal(err)
				}
				got, err := s.Order(id, "")
				if err != nil || got["status"] != want {
					t.Fatalf("status %v, want %v: %v", got["status"], want, err)
				}
				return got
			}
			got := get(tc.want)
			if tc.want == "expired" {
				all := o.Store.All()
				out := all[len(all)-1]["output"].(obj)
				if n, _ := out["review_partial_base_units"].(string); n != tc.review {
					t.Fatal("wrong review amount")
				}
				chain.pay(to, 1000000, 103)
				get("expired")
			}
			if tc.hide && tc.amount >= 1000000 {
				chain.mu.Lock()
				chain.hideLogs = false
				chain.mu.Unlock()
				get("issued")
			}
			if tc.review == "10000" {
				if got["certificate"].(obj)["payment"].(obj)["review_excess_base_units"] != "10000" {
					t.Fatal("missing excess")
				}
				treasury, _ := eth.NewAccount([]byte(strings.Repeat("t", 32)))
				chain.mu.Lock()
				chain.eth[treasury.Address] = 1e18
				chain.domain = eth.DomainSeparator("USDC", "2", s.ChainID, s.Token)
				s.Treasury, s.DomainSeparator = treasury, chain.domain
				chain.mu.Unlock()
				if s.Sweep() == nil {
					t.Fatal("lost reply reported success")
				}
				st := readSweeps(o.Store.All())[id]
				if st.openIntent < 0 || st.plan["tx_hash"] == nil {
					t.Fatal("missing durable sweep hash")
				}
				chain.mu.Lock()
				chain.hideLogs = true
				chain.mu.Unlock()
				if s.Sweep() == nil {
					t.Fatal("receipt without transfer")
				}
				chain.mu.Lock()
				chain.hideLogs = false
				chain.mu.Unlock()
				if err := s.Sweep(); err != nil {
					t.Fatal(err)
				}
				owner, _ := eth.ParseAddress(to)
				chain.mu.Lock()
				defer chain.mu.Unlock()
				if chain.sends != 1 || chain.tokenBalance(owner) != 10000 || chain.tokenBalance(treasury.Address) != 1000000 || !readSweeps(o.Store.All())[id].succeeded {
					t.Fatal("wrong excess or duplicate dispatch")
				}
			}
		})
	}
}

func TestWalletTransferEvidence(t *testing.T) {
	s := &Shop{Token: [20]byte{3}}
	good := eth.Log{Address: eth.ChecksumAddress(s.Token), Topics: []string{eth.TransferTopic, eth.AddressTopic([20]byte{4}), eth.AddressTopic([20]byte{5})},
		BlockNumber: "0x5", Data: fmt.Sprintf("0x%064x", 1000000), LogIndex: "0x1", TransactionHash: "0x" + strings.Repeat("a", 64)}
	first, _, _, _, err := s.transfer(good, 1, 5)
	if err != nil {
		t.Fatal(err)
	}
	alias := good
	alias.TransactionHash, alias.LogIndex = "0x"+strings.Repeat("A", 64), "0x01"
	second, _, _, _, err := s.transfer(alias, 1, 5)
	if err != nil || first != second {
		t.Fatal("duplicate logs not normalized")
	}
	for _, change := range []func(*eth.Log){
		func(l *eth.Log) { l.BlockNumber = "0x10000000000000001" },
		func(l *eth.Log) { l.BlockNumber = "0x6" },
		func(l *eth.Log) { l.Address = eth.ChecksumAddress([20]byte{4}) },
		func(l *eth.Log) { l.Topics[0] = l.TransactionHash },
		func(l *eth.Log) { l.Topics[2] = "0x01" + l.Topics[2][4:] },
		func(l *eth.Log) { l.Data = "0x+4" },
		func(l *eth.Log) { l.TransactionHash = "0x" },
	} {
		row := good
		row.Topics = append([]string{}, good.Topics...)
		change(&row)
		if _, _, _, _, e := s.transfer(row, 1, 5); e == nil {
			t.Fatal("accepted unrelated payment evidence")
		}
	}
}
