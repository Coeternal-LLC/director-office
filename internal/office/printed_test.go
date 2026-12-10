package office

import (
	"fmt"
	api "github.com/Coeternal-LLC/director-office/internal/printify"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/internal/entry"
	"github.com/Coeternal-LLC/director-office/internal/eth"
	"github.com/Coeternal-LLC/director-office/internal/shop"
)

type fakeHeldVendor struct{ calls int }

func (*fakeHeldVendor) SaleReady() bool      { return true }
func (*fakeHeldVendor) FixedRecipient() bool { return true }
func (*fakeHeldVendor) Recipient(api.Address) (api.Address, error) {
	return api.Address{Email: "buyer@example.invalid"}, nil
}
func (*fakeHeldVendor) QuoteSale(shop.Product, api.Address) error { return nil }
func (v *fakeHeldVendor) EnsureHeld(_ string, p shop.Product, recipient api.Address) (string, error) {
	if p.VendorID != "mug" || p.Variant != 12 || recipient.Email != "buyer@example.invalid" {
		return "", fmt.Errorf("unexpected variant")
	}
	v.calls++
	return "held-mug", nil
}

func TestPaymentCreatesOneHeldOrder(t *testing.T) {
	o, _ := newOffice(t, signer(t))
	add := func(e map[string]any) int {
		t.Helper()
		r, err := o.append(e)
		if err != nil {
			t.Fatal(err)
		}
		n, _ := entry.Int(r["seq"])
		return n
	}
	draftIntent := add(map[string]any{"role": "manager", "kind": "intent", "operation": "create", "action": shop.PrintDraft, "outcome": "pending"})
	draft := add(map[string]any{"kind": "result", "refers_to": map[string]any{"relation": "completes", "seq": draftIntent}, "role": "manager", "action": shop.PrintDraft, "operation": "create", "outcome": "success", "output": map[string]any{"result": map[string]any{"product": map[string]any{"title": "Sample mug", "id": "mug", "variants": []any{map[string]any{"id": 12, "price": 100}}}}}})
	if len(shop.Products(o.Store.All())) != 0 {
		t.Fatal("unapproved draft was listed")
	}
	i := add(map[string]any{"role": "director", "kind": "intent", "operation": "decide", "action": "Director call", "outcome": "pending", "input": map[string]any{"request": map[string]any{"context": map[string]any{"draft_seq": draft}}, "decision_form": map[string]any{"name": shop.PrintForm}}})
	add(map[string]any{"role": "director", "kind": "result", "operation": "decide", "action": "Director call", "outcome": "success", "refers_to": map[string]any{"relation": "completes", "seq": i}, "output": map[string]any{"decision": map[string]any{"form": shop.PrintForm, "act": shop.PrintAct, "status": "valid"}}})
	chain := &tokenChain{head: 1000}
	rpc := httptest.NewServer(chain)
	defer rpc.Close()
	vault, err := shop.NewVault(t.TempDir(), []byte(strings.Repeat("v", 32)))
	if err != nil {
		t.Fatal(err)
	}
	vendor := &fakeHeldVendor{}
	s := &Shop{Office: o, RPC: eth.NewRPC(rpc.URL), ChainID: 84532, TokenName: "USDC", PayRoot: []byte(strings.Repeat("p", 32)), Vault: vault, Confirmations: 3, TTL: time.Hour, MaxOpen: 3, PrintSale: vendor}
	product := fmt.Sprintf("print-%d", draft)
	v, token, err := s.PlaceOrder(product, "")
	if err != nil {
		t.Fatal(err)
	}
	id := entry.Str(v["order_id"])
	dest := entry.Str(v["pay"].(map[string]any)["to"])
	for n, amount := range []int64{999999, 1} {
		chain.pay(dest, amount, uint64(1001+n*5))
		chain.setHead(uint64(1004 + n*5))
		if err = s.Watch(30); err != nil {
			t.Fatal(err)
		}
		if err = s.FulfillPrint(); err != nil {
			t.Fatal(err)
		}
		if vendor.calls != n {
			t.Fatalf("after payment %d got %d submissions", n, vendor.calls)
		}
	}
	if err = s.FulfillPrint(); err != nil || vendor.calls != 1 {
		t.Fatal("repeated fulfillment", err)
	}
	receipt, err := s.Order(id, token)
	if err != nil || receipt["status"] != "on-hold" || receipt["printify_order_id"] != "held-mug" || receipt["certificate"] != nil {
		t.Fatal(receipt, err)
	}
	if _, _, err = s.PlaceOrder(product, ""); err == nil {
		t.Fatal("sold a second unit")
	}
}
