package office

import (
	"bytes"
	"crypto/rand"
	"errors"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	"github.com/Coeternal-LLC/director-office/go/internal/shop"
)

// buyer is a wallet holding some test USDC.
func (w *walletStore) buyer(usdc int64) *eth.Account {
	w.t.Helper()
	seed := make([]byte, 32)
	rand.Read(seed)
	a, err := eth.NewAccount(seed)
	if err != nil {
		w.t.Fatal(err)
	}
	if usdc > 0 {
		w.chain.pay(a.Hex(), usdc, 1)
	}
	return a
}

// signed is a's payment for an order, changed by edit before it is signed.
func (w *walletStore) signed(a *eth.Account, id, payTo string, edit func(*eth.TransferAuthorization)) *eth.TransferAuthorization {
	w.t.Helper()
	ta := &eth.TransferAuthorization{From: a.Address, To: mustAddr(w.t, payTo), Value: big.NewInt(1000000), ValidAfter: new(big.Int),
		ValidBefore: big.NewInt(w.now().Unix() + 200), Nonce: OrderNonce(id)}
	if edit != nil {
		edit(ta)
	}
	if err := a.SignTransferAuthorization(ta, w.DomainSeparator); err != nil {
		w.t.Fatal(err)
	}
	return ta
}

// settle moves the chain on until what was sent is deep enough, and writes the results.
func (w *walletStore) settle() {
	w.t.Helper()
	for i := 0; i < 2; i++ { // a payment that was lost is sent on the first pass
		if err := w.SettlePending(); err != nil {
			w.t.Fatal(err)
		}
		w.chain.mu.Lock()
		w.chain.head += w.Confirmations
		w.chain.mu.Unlock()
	}
	if err := w.SettlePending(); err != nil {
		w.t.Fatal(err)
	}
}

func (w *walletStore) sent() []*sentPayment { return readSent(w.Office.Store.All()) }

func TestBuyerPaysWithASignature(t *testing.T) {
	w := newWalletStore(t)
	id, to := w.order()
	ta := w.signed(w.buyer(2000000), id, to, nil)
	st, err := w.SettleOrder(id, ta)
	if err != nil || st.State != "submitted" || !strings.HasPrefix(st.TxHash, "0x") {
		t.Fatalf("%+v %v", st, err)
	}
	if again, err := w.SettleOrder(id, ta); err != nil || again.State != "submitted" || again.TxHash != st.TxHash {
		t.Fatalf("%+v %v", again, err)
	}
	w.settle()
	if again, err := w.SettleOrder(id, ta); err != nil || again.State != "settled" || again.TxHash != st.TxHash {
		t.Fatalf("%+v %v", again, err)
	}
	if v, _ := w.Order(id, ""); v["status"] != shop.SaleUnpaid || v["payment"].(map[string]any)["state"] != "settled" {
		t.Fatalf("only the payment watcher marks an order paid: %v", v)
	}
	w.chain.setHead(1100)
	if err := w.Watch(30); err != nil {
		t.Fatal(err)
	}
	if err := w.Fulfill(); err != nil || w.status(id) != shop.SaleHeld {
		t.Fatal(err, w.status(id))
	}
	// After the order is closed, the same signature still reports its payment; a new payer is refused.
	if again, err := w.SettleOrder(id, ta); err != nil || again.State != "settled" || len(w.sent()) != 1 {
		t.Fatalf("%+v %v", again, err)
	}
	if _, err := w.SettleOrder(id, w.signed(w.buyer(2000000), id, to, nil)); err == nil {
		t.Fatal("a second wallet paid for a paid order")
	}
	w.noLeaks(w.Describe())
}

func TestPaymentRefusals(t *testing.T) {
	w := newWalletStore(t)
	id, to := w.order()
	other, otherTo := w.order()
	a := w.buyer(5000000)
	n := w.Office.Store.Len()
	refuse := func(why, order string, ta *eth.TransferAuthorization) {
		t.Helper()
		var ue *UserError
		if _, err := w.SettleOrder(order, ta); !errors.As(err, &ue) || !strings.Contains(err.Error(), why) {
			t.Fatalf("want %q, got %v", why, err)
		}
	}
	refuse("does not match", other, w.signed(a, id, to, nil))
	refuse("does not match", id, w.signed(a, id, otherTo, nil))
	refuse("does not match", id, w.signed(a, id, to, func(x *eth.TransferAuthorization) { x.Value = big.NewInt(999999) }))
	refuse("does not match", id, w.signed(a, id, to, func(x *eth.TransferAuthorization) { x.ValidAfter = big.NewInt(1) }))
	refuse("must end within", id, w.signed(a, id, to, func(x *eth.TransferAuthorization) { x.ValidBefore = big.NewInt(w.now().Unix() - 1) }))
	refuse("must end within", id, w.signed(a, id, to, func(x *eth.TransferAuthorization) { x.ValidBefore = big.NewInt(w.now().Unix() + 900) }))
	forged := w.signed(a, id, to, nil)
	forged.From = w.buyer(5000000).Address
	refuse("signature is not valid", id, forged)
	refuse("does not hold enough", id, w.signed(w.buyer(0), id, to, nil))
	refuse("no such order", "0123456789abcdef", w.signed(a, id, to, nil))
	w.chain.mu.Lock()
	w.chain.eth[w.Wallet.Checkout.Address] = 5
	w.chain.mu.Unlock()
	var be *BusyError
	if _, err := w.SettleOrder(id, w.signed(a, id, to, nil)); !errors.As(err, &be) {
		t.Fatal(err)
	}
	if w.Office.Store.Len() != n || w.chain.txNonce[w.Wallet.Checkout.Address] != 0 {
		t.Fatal("a refused payment reached the log or the chain")
	}
	acct := w.Describe()["wallet"].(map[string]any)["checkout_account"].(map[string]any)
	if !strings.Contains(acct["note"].(string), w.Wallet.Checkout.Hex()) {
		t.Fatalf("/identity must say where to send gas: %v", acct)
	}
	w.clock = w.TTL + time.Second
	refuse("closed", id, w.signed(a, id, to, nil))
}

// A broadcast that is lost, then a restart: the same transaction is sent again, and pays once.
func TestLostBroadcastIsSentAgain(t *testing.T) {
	w := newWalletStore(t)
	id, to := w.order()
	w.drop = 1
	st, err := w.SettleOrder(id, w.signed(w.buyer(2000000), id, to, nil))
	if err != nil || st.State != "submitted" || len(w.chain.mined) != 0 {
		t.Fatalf("%+v %v", st, err)
	}
	fresh := *w.Wallet.Checkout
	w.Shop.Wallet = &Wallet{Printer: w.printer, Checkout: &fresh} // a restarted office
	w.settle()
	if p := w.sent(); len(p) != 1 || p[0].hash != st.TxHash || p[0].outcome != "success" || len(w.chain.mined) != 1 {
		t.Fatalf("%+v", p[0])
	}
}

// A block can be dropped. Its payment is sent again until it is deep enough, so the order is paid and
// the payments numbered after it are not stuck behind a missing number.
func TestDroppedPaymentIsSentAgain(t *testing.T) {
	w := newWalletStore(t)
	id, to := w.order()
	st, err := w.SettleOrder(id, w.signed(w.buyer(1000000), id, to, nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := w.SettlePending(); err != nil || w.sent()[0].outcome != "" {
		t.Fatal("a receipt in the newest block was taken as final", err)
	}
	w.chain.drop(st.TxHash)
	w.settle()
	if p := w.sent()[0]; p.outcome != "success" || w.chain.txNonce[w.Wallet.Checkout.Address] != 1 {
		t.Fatalf("%+v", p)
	}
	if err := w.Watch(30); err != nil || w.status(id) != shop.SalePaid {
		t.Fatal(err, w.status(id))
	}
}

func TestBuyersAtOnceGetTheirOwnTransactionNumbers(t *testing.T) {
	w := newWalletStore(t)
	w.Treasury, _ = eth.NewAccount(bytes.Repeat([]byte{9}, 32))
	var wg sync.WaitGroup
	w.drop = 2 // two are still unknown to the node while the others are numbered
	for i := 0; i < 4; i++ {
		id, to := w.order()
		ta := w.signed(w.buyer(1000000), id, to, nil)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := w.SettleOrder(id, ta); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	for i, p := range w.sent() {
		tx, from, err := eth.DecodeTx(hexBytes(p.raw))
		if err != nil || tx.Nonce != uint64(i) || p.nonce != uint64(i) || from != w.Wallet.Checkout.Address {
			t.Fatalf("payment %d: number %d from %x, %v", i, tx.Nonce, from, err)
		}
	}
	w.settle()
	if err := errors.Join(w.Watch(30), w.Sweep()); err != nil {
		t.Fatal(err)
	}
	if got := w.chain.txNonce[w.Treasury.Address]; got != 0 { // it holds no ETH, so it cannot have sent any
		t.Fatalf("the treasury sent %d transactions", got)
	}
	for _, s := range shop.Sales(w.Office.Store.All()) {
		if s.State != shop.SalePaid {
			t.Fatalf("%+v", s)
		}
	}
}

func TestRevertedPaymentCanBeSignedAgain(t *testing.T) {
	w := newWalletStore(t)
	id, to := w.order()
	a := w.buyer(3000000)
	fail := func() {
		t.Helper()
		w.drop = 1
		st, err := w.SettleOrder(id, w.signed(a, id, to, nil))
		var be *BusyError
		if _, err := w.SettleOrder(id, w.signed(w.buyer(1000000), id, to, nil)); !errors.As(err, &be) {
			t.Fatal("two wallets paid at once", err)
		}
		if err != nil {
			t.Fatal(err)
		}
		w.chain.mu.Lock()
		w.chain.mined[st.TxHash] = "0x0"
		w.chain.mu.Unlock()
		w.settle()
	}
	fail()
	if v, _ := w.Order(id, ""); v["payment"].(map[string]any)["state"] != "failed" || v["status"] != shop.SaleUnpaid {
		t.Fatalf("%v", v)
	}
	// Another wallet may pay now: the first one's payment is over.
	if st, err := w.SettleOrder(id, w.signed(w.buyer(1000000), id, to, nil)); err != nil || st.State != "submitted" {
		t.Fatal(st, err)
	}
	id, to = w.order()
	for i := 0; i < maxPaymentAttempts; i++ {
		fail()
	}
	if _, err := w.SettleOrder(id, w.signed(a, id, to, nil)); err == nil || !strings.Contains(err.Error(), "too often") {
		t.Fatal(err)
	}
	// A stranger's failures leave the buyer room, but do not go on for ever.
	a = w.buyer(1000000)
	for i := maxPaymentAttempts; i < maxOrderAttempts; i++ {
		fail()
		a = w.buyer(1000000)
	}
	if _, err := w.SettleOrder(id, w.signed(a, id, to, nil)); err == nil || !strings.Contains(err.Error(), "too often") {
		t.Fatal(err)
	}
}

// A certificate can be paid the same way, and its order also waits for a payment the scan missed.
func TestCertificatePaidWithASignature(t *testing.T) {
	w := newWalletStore(t)
	view, _, err := w.PlaceOrder("cert-1", "hello")
	if err != nil {
		t.Fatal(err)
	}
	id, to := view["order_id"].(string), view["pay"].(map[string]any)["to"].(string)
	if _, err := w.SettleOrder(id, w.signed(w.buyer(1000000), id, to, nil)); err != nil {
		t.Fatal(err)
	}
	w.hiding("eth_getLogs", true)
	w.chain.setHead(1100)
	w.clock = w.TTL + shop.ExpiryGrace + time.Minute
	if err := w.Watch(30); err != nil || w.status(id) != shop.SaleUnpaid {
		t.Fatal(err, w.status(id))
	}
	w.hiding("eth_getLogs", false)
	if err := w.Watch(30); err != nil || w.status(id) != "issued" {
		t.Fatal(err, w.status(id))
	}
}

// Anyone can sign with a key that holds nothing: that costs one chain call, up to the limit, and
// nobody else waits for it.
func TestEmptyWalletsHoldNobodyUp(t *testing.T) {
	w := newWalletStore(t)
	id, to := w.order()
	w.Wallet.PaymentsPerMinute = 3
	empty, rich := w.buyer(0), w.signed(w.buyer(1000000), id, to, nil)
	w.rpcMu.Lock()
	w.hold = make(chan struct{})
	w.rpcMu.Unlock()
	done := make(chan error, 2)
	for i := 0; i < 2; i++ {
		ta := w.signed(empty, id, to, nil)
		go func() {
			_, err := w.SettleOrder(id, ta)
			done <- err
		}()
	}
	for n := 0; n < 2; time.Sleep(time.Millisecond) {
		w.rpcMu.Lock()
		n = w.calls["eth_call"]
		w.rpcMu.Unlock()
	}
	within(t, "a pass over the payments", w.SettlePending)
	within(t, "the payment watcher", func() error { return w.Watch(30) })
	w.rpcMu.Lock()
	close(w.hold)
	w.hold = nil
	w.rpcMu.Unlock()
	for i := 0; i < 2; i++ {
		if err := <-done; err == nil || !strings.Contains(err.Error(), "does not hold enough") {
			t.Fatal(err)
		}
	}
	w.rpcMu.Lock()
	n := w.calls["eth_call"]
	w.rpcMu.Unlock()
	if n != 2 {
		t.Fatalf("%d chain calls for two empty wallets", n)
	}
	if st, err := w.SettleOrder(id, rich); err != nil || st.State != "submitted" {
		t.Fatal(st, err)
	}
	var be *BusyError
	other, otherTo := w.order()
	if _, err := w.SettleOrder(other, w.signed(empty, other, otherTo, nil)); !errors.As(err, &be) || !be.Limited {
		t.Fatal(err)
	}
	if st, err := w.SettleOrder(id, rich); err != nil || st.State != "submitted" {
		t.Fatal("asking after a payment must not count", st, err)
	}
	w.clock = time.Minute
	if _, err := w.SettleOrder(other, w.signed(w.buyer(1000000), other, otherTo, nil)); err != nil {
		t.Fatal(err)
	}
}

// A little USDC at an order's address, from anyone, does not stop the buyer's signed payment.
func TestDustDoesNotBlockASignedPayment(t *testing.T) {
	w := newWalletStore(t)
	id, to := w.order()
	w.pay(to, 1)
	if _, err := w.SettleOrder(id, w.signed(w.buyer(1000000), id, to, nil)); err != nil {
		t.Fatal(err)
	}
	w.settle()
	if err := w.Watch(30); err != nil || w.status(id) != shop.SalePaid {
		t.Fatal(err, w.status(id))
	}
	full, fullTo := w.order() // the whole price is there, whether or not the watcher has seen it
	w.chain.pay(fullTo, 1000000, 5000)
	if _, err := w.SettleOrder(full, w.signed(w.buyer(1000000), full, fullTo, nil)); err == nil || !strings.Contains(err.Error(), "already received") {
		t.Fatal(err)
	}
}

// The buyer's authorization is public once it is logged. When someone else hands it in first, the
// office's own transaction reverts, and the log must not say that no money moved.
func TestAuthorizationHandedInBySomeoneElse(t *testing.T) {
	w := newWalletStore(t)
	id, to := w.order()
	ta := w.signed(w.buyer(2000000), id, to, nil)
	w.drop = 1
	st, err := w.SettleOrder(id, ta)
	if err != nil {
		t.Fatal(err)
	}
	other := w.buyer(0)
	w.chain.mu.Lock()
	w.chain.eth[other.Address] = 1e18
	w.chain.mu.Unlock()
	raw, _, _ := other.Sign(&eth.Tx{ChainID: w.ChainID, MaxPriorityFeePerGas: big.NewInt(1), MaxFeePerGas: big.NewInt(1), Gas: 1,
		To: w.Token, Value: new(big.Int), Data: ta.Calldata()})
	if _, err := w.RPC.SendRaw(raw); err != nil {
		t.Fatal(err)
	}
	w.chain.mu.Lock()
	w.chain.mined[st.TxHash] = "0x0"
	w.chain.mu.Unlock()
	w.settle()
	out := w.Office.Store.Last()["output"].(map[string]any)
	if out["authorization_used"] != true || strings.Contains(out["error"].(string), "no money moved") {
		t.Fatalf("%v", out)
	}
	if v, _ := w.Order(id, ""); v["payment"].(map[string]any)["state"] != "already used" {
		t.Fatalf("%v", v)
	}
	if _, err := w.SettleOrder(id, ta); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Fatal(err)
	}
	if err := w.Watch(30); err != nil || w.status(id) != shop.SalePaid {
		t.Fatal(err, w.status(id))
	}
}

// A stranger's authorization that was used up says nothing about the buyer's: the order's view names
// its payer, so the checkout page can tell, and the buyer's own payment is taken.
func TestAStrangersUsedPaymentLeavesTheBuyerFree(t *testing.T) {
	w := newWalletStore(t)
	id, to := w.order()
	stranger := w.buyer(1000000)
	w.drop = 1
	st, err := w.SettleOrder(id, w.signed(stranger, id, to, nil))
	if err != nil {
		t.Fatal(err)
	}
	nonce := OrderNonce(id)
	w.chain.mu.Lock() // cancelled on the token before the result is written
	w.chain.mined[st.TxHash] = "0x0"
	w.chain.usedNonce[eth.Hex(word32(stranger.Address))+eth.Hex(nonce[:])] = true
	w.chain.mu.Unlock()
	w.settle()
	if v, _ := w.Order(id, ""); v["payment"].(map[string]any)["state"] != "already used" || v["payment"].(map[string]any)["payer"] != stranger.Hex() {
		t.Fatalf("%v", v)
	}
	if st, err := w.SettleOrder(id, w.signed(w.buyer(1000000), id, to, nil)); err != nil || st.State != "submitted" {
		t.Fatal(st, err)
	}
}

func (w *walletStore) setBaseFee(wei int64) {
	w.chain.mu.Lock()
	w.chain.strict, w.chain.baseFee = true, wei
	w.chain.mu.Unlock()
}

// signedPayment places an order and hands in a new buyer's payment for it.
func (w *walletStore) signedPayment() (id string) {
	w.t.Helper()
	id, to := w.order()
	if _, err := w.SettleOrder(id, w.signed(w.buyer(1000000), id, to, nil)); err != nil {
		w.t.Fatal(err)
	}
	return id
}

// A payment whose fee the chain no longer takes is sent again at a higher one, with the same number,
// so it does not hold up those numbered after it.
func TestFeeIsRaisedWhenTheBaseFeeOutgrowsIt(t *testing.T) {
	w := newWalletStore(t)
	w.setBaseFee(1000)
	w.drop = 3
	ids := []string{w.signedPayment(), w.signedPayment()}
	w.setBaseFee(1900) // still covered: the same transactions are sent again, the first is lost once more
	if err := w.SettlePending(); err != nil || len(w.sent()[0].txs) != 1 {
		t.Fatal(err, w.sent()[0])
	}
	w.setBaseFee(5000)
	ids = append(ids, w.signedPayment())
	w.settle()
	sent := w.sent()
	for i, want := range []int{2, 2, 1} {
		p := sent[i]
		tx, _, err := eth.DecodeTx(hexBytes(p.raw))
		if err != nil || p.outcome != "success" || len(p.txs) != want || tx.Nonce != uint64(i) || p.hash != p.txs[want-1].hash {
			t.Fatalf("payment %d: %v %+v", i, err, p)
		}
	}
	if err := w.Watch(30); err != nil || len(sent) != 3 {
		t.Fatal(err, len(sent))
	}
	for _, id := range ids {
		if w.status(id) != shop.SalePaid {
			t.Error(id, w.status(id))
		}
	}
	if c := openIntents(w.Office.Store.All(), w.now().Add(2*time.Hour), time.Hour); !c.Passed {
		t.Fatalf("%+v", c)
	}
	mirrors(t, w.Office, false)
	w.noLeaks()
}

// The chain can still take the first transaction after its fee was raised. The payment then counts
// once, under the hash that was mined.
func TestFirstTransactionMinedAfterItsFeeWasRaised(t *testing.T) {
	w := newWalletStore(t)
	w.setBaseFee(1000)
	w.drop = 2
	id := w.signedPayment()
	first := *w.sent()[0]
	w.setBaseFee(5000)
	if err := w.SettlePending(); err != nil || len(w.sent()) != 1 || w.sent()[0].hash == first.hash {
		t.Fatal(err, w.sent()[0])
	}
	w.setBaseFee(1000)
	if _, err := w.RPC.SendRaw(hexBytes(first.raw)); err != nil {
		t.Fatal(err)
	}
	w.settle()
	if p := w.sent()[0]; p.outcome != "success" || p.hash != first.hash || !p.txs[0].closed || !p.txs[1].closed {
		t.Fatalf("%+v", p)
	}
	n := w.Office.Store.Len()
	w.settle()
	if err := w.Watch(30); err != nil || w.status(id) != shop.SalePaid || w.Office.Store.Len() != n+1 {
		t.Fatal(err, w.status(id))
	}
}
