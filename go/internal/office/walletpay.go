package office

// Submitting a buyer's payment. The buyer signs one transfer of exactly the order's amount to the
// order's own address (EIP-3009), and the checkout account sends it and pays the gas, so a buyer
// needs no ETH. The payment watcher (Shop.Watch) finds the transfer like any other: nothing here
// marks an order paid.
//
//   - The checkout account is its own derived account. Its transaction numbers never mix with the
//     treasury's, which the sweep uses (sweep.go).
//   - The signed transaction is in the log before it is sent, so a lost answer or a restart sends
//     the same one again. It can pay only the order's address, only once.
//   - Anyone may hand in a signature: it can do nothing but pay for the order.

import (
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/shop"
)

// CheckoutDomain is the key derivation domain of the checkout account.
const CheckoutDomain = "coeternal/company/shop-checkout/v1"

const (
	// maxPaymentAttempts bounds failed payments per order: each costs the checkout account gas.
	maxPaymentAttempts = 3
	// PaymentWindow is how long, in seconds, a buyer's authorization may run.
	PaymentWindow = 300
	paymentGas    = 120000 // an upper figure for one transfer, to say how much ETH is needed
)

// ErrOrderClosed refuses a payment for an order that no longer takes one.
var ErrOrderClosed = &UserError{"this order is closed to payments"}

// OrderNonce is the authorization nonce a buyer signs for an order. The token accepts it once.
func OrderNonce(orderID string) [32]byte {
	var n [32]byte
	copy(n[:], eth.Keccak256([]byte("coeternal/shop/payment/v1/"+orderID)))
	return n
}

// CheckoutEvidence is the checkout account's entry in the startup attestation's accounts.
func (s *Shop) CheckoutEvidence() map[string]any {
	a := s.Wallet.Checkout
	return map[string]any{"purpose": "shop checkout", "address": a.Hex(), "public_key": a.PublicKey(),
		"key_domain": CheckoutDomain, "chain_id": s.ChainID}
}

// sentPayment is one payment the office submitted, from its log entries.
type sentPayment struct {
	seq     int
	orderID string
	payer   string
	nonce   uint64 // the checkout account's transaction number
	hash    string
	raw     string // the signed transaction
	outcome string // "" while it has no result
}

func (p *sentPayment) state() string {
	switch p.outcome {
	case "":
		return "submitted"
	case "success":
		return "settled"
	}
	return "failed"
}

// readSent reads the submitted payments, in transaction order: they are numbered as they are logged.
func readSent(all []entry.Entry) []*sentPayment {
	var out []*sentPayment
	bySeq := map[int]*sentPayment{}
	for _, e := range all {
		if e["action"] != shop.PaymentAction || e["role"] != "service" {
			continue
		}
		seq, _ := entry.Int(e["seq"])
		if e["kind"] == "intent" {
			in, _ := e["input"].(map[string]any)
			n, _ := entry.Int(in["tx_nonce"])
			p := &sentPayment{seq: seq, orderID: entry.Str(in["order_id"]), payer: entry.Str(in["from"]), nonce: uint64(n),
				hash: entry.Str(in["tx_hash"]), raw: entry.Str(in["signed_tx"])}
			out, bySeq[seq] = append(out, p), p
			continue
		}
		ref, _ := e["refers_to"].(map[string]any)
		is, _ := entry.Int(ref["seq"])
		if p := bySeq[is]; p != nil {
			p.outcome = entry.Str(e["outcome"])
		}
	}
	return out
}

// PaymentState is how far a submitted payment has come.
type PaymentState struct {
	State  string // submitted, settled or failed
	TxHash string
	Payer  string
}

func (w *Wallet) setStatus(kv ...any) {
	w.statusMu.Lock()
	defer w.statusMu.Unlock()
	if w.status == nil {
		w.status = map[string]any{}
	}
	for i := 0; i+1 < len(kv); i += 2 {
		w.status[kv[i].(string)] = kv[i+1]
	}
}

// gas reads the fee to offer and whether the checkout account can pay it, with room for Base's L1
// data fee as in the sweep, and notes what it needs for /identity.
func (s *Shop) gas() (tip, maxFee *big.Int, funded bool, err error) {
	w := s.Wallet
	tip, err1 := s.RPC.PriorityFee()
	base, err2 := s.RPC.BaseFee()
	bal, err3 := s.RPC.Balance(w.Checkout.Address)
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, nil, false, fmt.Errorf("reading gas prices or the checkout account's balance: %w", err)
	}
	maxFee = new(big.Int).Add(new(big.Int).Mul(base, big.NewInt(2)), tip)
	need := new(big.Int).Mul(maxFee, big.NewInt(3*paymentGas))
	if bal.Cmp(need) < 0 {
		w.setStatus("balance_eth", eth.FormatEther(bal), "note", fmt.Sprintf("unfunded for gas: send at least %s ETH on %s to %s",
			eth.FormatEther(need), ChainName(s.ChainID), w.Checkout.Hex()))
		return tip, maxFee, false, nil
	}
	w.setStatus("balance_eth", eth.FormatEther(bal), "note", nil)
	return tip, maxFee, true, nil
}

// SettleOrder submits a buyer's signed payment for an order. Handing in the same order again, by
// the same payer, reports how that payment is doing and never pays twice.
func (s *Shop) SettleOrder(id string, a *eth.TransferAuthorization) (*PaymentState, error) {
	w := s.Wallet
	if w == nil {
		return nil, &UserError{"the office does not submit payments"}
	}
	find := func() *order {
		for _, o := range readOrders(s.Office.Store.All()) {
			if o.id == id {
				return o
			}
		}
		return nil
	}
	// Everything that can be checked without the chain or a lock comes first.
	o := find()
	if o == nil {
		return nil, &UserError{"no such order"}
	}
	if a.To != o.payTo || a.Value.Cmp(o.amount) != 0 || a.Nonce != OrderNonce(id) || a.ValidAfter.Sign() != 0 || !a.ValidBefore.IsInt64() {
		return nil, &UserError{"the authorization does not match this order"}
	}
	if signer, err := a.Signer(s.DomainSeparator); err != nil || signer != a.From {
		return nil, &UserError{"the authorization's signature is not valid"}
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	from := eth.ChecksumAddress(a.From)
	sent := readSent(s.Office.Store.All())
	failed := 0
	for _, p := range sent {
		if p.orderID != id {
			continue
		}
		if p.outcome != "" && p.outcome != "success" {
			failed++
			continue
		}
		if p.payer != from {
			return nil, &UserError{"another wallet is already paying for this order"}
		}
		if p.outcome == "" {
			if err := s.settlePayment(p); err != nil {
				return nil, err
			}
		}
		if p.state() != "failed" {
			return &PaymentState{p.state(), p.hash, from}, nil
		}
		return nil, &UserError{"the payment failed on chain and no money moved; check the wallet's balance and sign again"}
	}
	if o = find(); o.resultSeq >= 0 {
		return nil, ErrOrderClosed
	}
	now, before := s.now().Unix(), a.ValidBefore.Int64()
	switch {
	case now >= o.expiresAt.Unix():
		return nil, ErrOrderClosed
	case before <= now || before > now+PaymentWindow+5 || before > o.expiresAt.Unix():
		return nil, &UserError{fmt.Sprintf("the authorization must end within %d seconds and before the order expires", PaymentWindow)}
	case failed >= maxPaymentAttempts:
		return nil, &UserError{"payments for this order have failed too often; place a new order"}
	}
	bal, err := s.RPC.TokenBalance(s.Token, o.payTo)
	if err != nil {
		return nil, err
	}
	if bal.Sign() > 0 {
		return nil, &UserError{"this order has already received a payment; check the order's status"}
	}
	tip, maxFee, funded, err := s.gas()
	if err != nil {
		return nil, err
	}
	if !funded {
		return nil, &BusyError{"the office cannot submit payments now; nothing was charged", false}
	}
	holds, err := s.RPC.TokenBalance(s.Token, a.From)
	if err != nil {
		return nil, err
	}
	if holds.Cmp(a.Value) < 0 {
		return nil, &UserError{"the wallet does not hold enough " + s.TokenName + " on " + ChainName(s.ChainID)}
	}
	data := a.Calldata()
	gas, err := s.RPC.EstimateGas(w.Checkout.Address, s.Token, data) // runs the transfer without sending it
	if err != nil {
		if strings.Contains(err.Error(), "revert") {
			return nil, &UserError{"the token refused this payment; sign again"}
		}
		return nil, err
	}
	n, err := s.RPC.PendingNonce(w.Checkout.Address)
	if err != nil {
		return nil, err
	}
	for _, p := range sent { // the node may not have seen the last ones yet
		n = max(n, p.nonce+1)
	}
	raw, hash, err := w.Checkout.Sign(&eth.Tx{ChainID: s.ChainID, Nonce: n, MaxPriorityFeePerGas: tip, MaxFeePerGas: maxFee,
		Gas: gas * 12 / 10, To: s.Token, Value: new(big.Int), Data: data})
	if err != nil {
		return nil, err
	}
	p := &sentPayment{orderID: id, payer: from, nonce: n, hash: eth.Hex(hash), raw: eth.Hex(raw)}
	plain, err := jcs.Plain(map[string]any{"order_id": id, "order_seq": o.seq, "from": from, "to": eth.ChecksumAddress(o.payTo),
		"token": eth.ChecksumAddress(s.Token), "amount_base_units": o.amount.String(),
		"method": "transferWithAuthorization (EIP-3009), signed by the buyer and submitted by the checkout account",
		"nonce":  eth.Hex(a.Nonce[:]), "valid_before": before, "submitted_by": w.Checkout.Hex(), "tx_nonce": n,
		"tx_hash": p.hash, "signed_tx": p.raw})
	if err != nil {
		return nil, err
	}
	ref, err := jcs.Hash(plain)
	if err != nil {
		return nil, err
	}
	in, err := s.Office.append(map[string]any{"kind": "intent", "operation": "transfer", "action": shop.PaymentAction,
		"role": "service", "system": s.system(), "via": s.via(), "outcome": "pending", "reference": ref, "input": plain,
		"amount":    shop.FormatUSDC(o.amount) + " " + s.TokenName + " (testnet)",
		"refers_to": map[string]any{"seq": o.seq, "relation": "follows"}})
	if err != nil {
		return nil, err
	}
	p.seq, _ = entry.Int(in["seq"])
	s.send(p)
	return &PaymentState{p.state(), p.hash, from}, nil
}

// send broadcasts a logged payment. An error decides nothing: the node may have it already, and
// SettlePending sends it again until the chain shows it.
func (s *Shop) send(p *sentPayment) {
	s.RPC.SendRaw(hexBytes(p.raw))
}

// settlePayment writes a submitted payment's result once its transaction is as deep in the chain as
// Watch asks of a transfer. Until then the chain can still drop it, so one that shows in no block is
// sent again: later payments are numbered after it and wait for it.
func (s *Shop) settlePayment(p *sentPayment) error {
	r, err := s.RPC.Receipt(p.hash)
	if err != nil {
		return err
	}
	if r == nil {
		s.send(p)
		return nil
	}
	head, err := s.RPC.BlockNumber()
	if err != nil {
		return err
	}
	if at, err := eth.ParseQuantity(r.BlockNumber); err != nil || at.Uint64()+s.Confirmations > head {
		return err
	}
	out := map[string]any{"order_id": p.orderID, "tx_hash": p.hash, "explorer": explorer(s.ChainID) + p.hash,
		"block_number": r.BlockNumber, "status": r.Status, "fee_eth": eth.FormatEther(r.Fee())}
	p.outcome = "success"
	if r.Status != "0x1" {
		p.outcome, out["error"] = "failure", "the transaction reverted: no money moved"
	}
	_, err = s.Office.append(map[string]any{"kind": "result", "operation": "transfer", "action": shop.PaymentAction,
		"role": "service", "system": s.system(), "via": s.via(), "outcome": p.outcome, "reference": p.hash,
		"refers_to": map[string]any{"seq": p.seq, "relation": "completes"}, "output": out})
	return err
}

// SettlePending follows every submitted payment that has no result yet, sending again, in order,
// those the chain does not show: a broadcast can be lost, and the office can stop right after
// writing the intent.
func (s *Shop) SettlePending() error {
	if s.Wallet == nil {
		return nil
	}
	s.Wallet.mu.Lock()
	defer s.Wallet.mu.Unlock()
	_, _, _, err := s.gas() // keeps the balance in /identity current
	errs := []error{err}
	for _, p := range readSent(s.Office.Store.All()) {
		if p.outcome != "" {
			continue
		}
		errs = append(errs, s.settlePayment(p))
	}
	return errors.Join(errs...)
}

// paymentStatus adds the order's latest submitted payment to its public view.
func paymentStatus(all []entry.Entry, id string, view map[string]any) {
	for _, p := range readSent(all) {
		if p.orderID == id {
			view["payment"] = map[string]any{"state": p.state(), "tx_hash": p.hash}
		}
	}
}

// submitted says whether the office has submitted any payment for the order.
func submitted(all []entry.Entry, id string) bool {
	for _, p := range readSent(all) {
		if p.orderID == id {
			return true
		}
	}
	return false
}
