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
//   - When the base fee has risen past what a logged transaction offers, the payment is signed again
//     with the same transaction number and a higher fee, logged and sent: the chain takes only one.
//   - Anyone may hand in a signature: it can do nothing but pay for the order.

import (
	"errors"
	"fmt"
	"maps"
	"math/big"
	"strings"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	"github.com/Coeternal-LLC/director-office/go/internal/shop"
)

// CheckoutDomain is the key derivation domain of the checkout account.
const CheckoutDomain = "coeternal/company/shop-checkout/v1"

const (
	// Failed payments cost the checkout account gas, so they are bounded: per order and wallet, and
	// per order over all wallets, with room left for the buyer when a stranger's payments fail.
	maxPaymentAttempts = 3
	maxOrderAttempts   = 10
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
	orderID string
	payer   string
	nonce   uint64 // the checkout account's transaction number
	hash    string // of the latest transaction, or of the one the chain took
	raw     string // the latest signed transaction
	txs     []sentTx
	outcome string // "" while it has no result
	used    bool   // it failed because the buyer's authorization had already been used on chain
}

// sentTx is one transaction of a payment: there are more when its fee had to be raised.
type sentTx struct {
	seq    int // its intent
	hash   string
	closed bool // it has its result: the chain took another one
}

func (p *sentPayment) state() string {
	switch p.outcome {
	case "":
		return "submitted"
	case "success":
		return "settled"
	}
	if p.used {
		return "already used"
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
			old, _ := entry.Int(in["replaces_seq"])
			p := bySeq[old]
			if in["replaces_seq"] == nil || p == nil {
				p = &sentPayment{orderID: entry.Str(in["order_id"]), payer: entry.Str(in["from"]), nonce: uint64(n)}
				out = append(out, p)
			}
			p.hash, p.raw, bySeq[seq] = entry.Str(in["tx_hash"]), entry.Str(in["signed_tx"]), p
			p.txs = append(p.txs, sentTx{seq: seq, hash: p.hash})
			continue
		}
		ref, _ := e["refers_to"].(map[string]any)
		is, _ := entry.Int(ref["seq"])
		p := bySeq[is]
		if p == nil {
			continue
		}
		res, _ := e["output"].(map[string]any)
		for i := range p.txs {
			p.txs[i].closed = p.txs[i].closed || p.txs[i].seq == is
		}
		if res["mined_instead"] == nil {
			p.outcome, p.hash = entry.Str(e["outcome"]), entry.Str(res["tx_hash"])
			p.used = res["authorization_used"] == true
		}
	}
	return out
}

// PaymentState is how far a submitted payment has come.
type PaymentState struct {
	State  string // submitted or settled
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

// payable says from the log alone whether an order takes this authorization. When the same payer
// has a payment for it that is on its way or done, that is the answer instead.
func (s *Shop) payable(id string, a *eth.TransferAuthorization) (o *order, sent []*sentPayment, done *PaymentState, err error) {
	all := s.Office.Store.All()
	for _, x := range readOrders(all) {
		if x.id == id {
			o = x
		}
	}
	if o == nil {
		return nil, nil, nil, &UserError{"no such order"}
	}
	if a.To != o.payTo || a.Value.Cmp(o.amount) != 0 || a.Nonce != OrderNonce(id) || a.ValidAfter.Sign() != 0 || !a.ValidBefore.IsInt64() {
		return nil, nil, nil, &UserError{"the authorization does not match this order"}
	}
	from := eth.ChecksumAddress(a.From)
	sent = readSent(all)
	failed, mine := 0, 0
	for _, p := range sent {
		switch {
		case p.orderID != id:
		case p.state() == "failed":
			failed++
			if p.payer == from {
				mine++
			}
		case p.used && p.payer == from:
			return nil, nil, nil, &UserError{"this wallet's signed payment was already used on chain; check the order's status"}
		case p.used: // if it moved the money, that shows in the order's balance; it cost gas all the same
			failed++
		case p.payer != from && p.outcome == "": // for seconds only; two at once could both go through
			return nil, nil, nil, &BusyError{"another wallet is paying for this order right now; nothing was charged, try again in a minute", false}
		case p.payer != from:
			return nil, nil, nil, &UserError{"another wallet has paid for this order"}
		default:
			return o, sent, &PaymentState{p.state(), p.hash, from}, nil
		}
	}
	now, before := s.now().Unix(), a.ValidBefore.Int64()
	switch {
	case o.resultSeq >= 0, now >= o.expiresAt.Unix():
		err = ErrOrderClosed
	case before <= now || before > now+PaymentWindow+5 || before > o.expiresAt.Unix():
		err = &UserError{fmt.Sprintf("the authorization must end within %d seconds and before the order expires", PaymentWindow)}
	case mine >= maxPaymentAttempts, failed >= maxOrderAttempts:
		err = &UserError{"payments for this order have failed too often; place a new order"}
	}
	return o, sent, nil, err
}

// SettleOrder submits a buyer's signed payment for an order. Handing in the same order again, by
// the same payer, reports how that payment is doing and never pays twice.
//
// Anyone can call it with a key made up on the spot, so what the log and the signature can settle
// comes first, then a limit on the rest, then the payer's balance. No lock is held while the chain
// answers about a payment that may come to nothing.
func (s *Shop) SettleOrder(id string, a *eth.TransferAuthorization) (*PaymentState, error) {
	w := s.Wallet
	if w == nil {
		return nil, &UserError{"the office does not submit payments"}
	}
	if signer, err := a.Signer(s.DomainSeparator); err != nil || signer != a.From {
		return nil, &UserError{"the authorization's signature is not valid"}
	}
	o, _, done, err := s.payable(id, a)
	if err != nil || done != nil {
		return done, err
	}
	if !w.payments.take(s.now(), w.PaymentsPerMinute) {
		return nil, &BusyError{"many people are paying; nothing was charged, try again in a minute", true}
	}
	holds, err := s.RPC.TokenBalance(s.Token, a.From)
	if err != nil {
		return nil, err
	}
	if holds.Cmp(a.Value) < 0 {
		return nil, &UserError{"the wallet does not hold enough " + s.TokenName + " on " + ChainName(s.ChainID)}
	}
	bal, err := s.RPC.TokenBalance(s.Token, o.payTo)
	if err != nil {
		return nil, err
	}
	if bal.Cmp(o.amount) >= 0 { // less is no reason to refuse: anyone can send a little to a public address
		return nil, &UserError{"this order has already received a payment; check the order's status"}
	}
	tip, maxFee, funded, err := s.gas()
	if err != nil {
		return nil, err
	}
	if !funded {
		return nil, &BusyError{"the office cannot submit payments now; nothing was charged", false}
	}
	tx := &eth.Tx{ChainID: s.ChainID, MaxPriorityFeePerGas: tip, MaxFeePerGas: maxFee, To: s.Token, Value: new(big.Int), Data: a.Calldata()}
	gas, err := s.RPC.EstimateGas(w.Checkout.Address, s.Token, tx.Data) // runs the transfer without sending it
	if err != nil {
		if strings.Contains(err.Error(), "revert") {
			return nil, &UserError{"the token refused this payment; sign again"}
		}
		return nil, err
	}
	tx.Gas = gas * 12 / 10
	p, done, err := s.logPayment(id, a, tx)
	if err != nil || done != nil {
		return done, err
	}
	s.send(p)
	return &PaymentState{p.state(), p.hash, p.payer}, nil
}

// logPayment numbers and signs a payment's transaction and writes its intent, one at a time. The
// order may have been paid since it was last looked at, so it is checked once more.
func (s *Shop) logPayment(id string, a *eth.TransferAuthorization, tx *eth.Tx) (*sentPayment, *PaymentState, error) {
	w := s.Wallet
	w.mu.Lock()
	defer w.mu.Unlock()
	o, sent, done, err := s.payable(id, a)
	if err != nil || done != nil {
		return nil, done, err
	}
	if tx.Nonce, err = s.RPC.PendingNonce(w.Checkout.Address); err != nil {
		return nil, nil, err
	}
	for _, p := range sent { // the node may not have seen the last ones yet
		tx.Nonce = max(tx.Nonce, p.nonce+1)
	}
	raw, hash, err := w.Checkout.Sign(tx)
	if err != nil {
		return nil, nil, err
	}
	p := &sentPayment{orderID: id, payer: eth.ChecksumAddress(a.From), nonce: tx.Nonce, hash: eth.Hex(hash), raw: eth.Hex(raw)}
	err = s.logTx(p, shop.FormatUSDC(o.amount)+" "+s.TokenName+" (testnet)", map[string]any{"seq": o.seq, "relation": "follows"}, map[string]any{
		"order_id": id, "order_seq": o.seq, "from": p.payer, "to": eth.ChecksumAddress(o.payTo),
		"token": eth.ChecksumAddress(s.Token), "amount_base_units": o.amount.String(),
		"method": "transferWithAuthorization (EIP-3009), signed by the buyer and submitted by the checkout account",
		"nonce":  eth.Hex(a.Nonce[:]), "valid_before": a.ValidBefore.Int64(), "submitted_by": w.Checkout.Hex(), "tx_nonce": p.nonce,
		"tx_hash": p.hash, "signed_tx": p.raw})
	if err != nil {
		return nil, nil, err
	}
	return p, nil, nil
}

// logTx writes the intent of a payment's latest transaction.
func (s *Shop) logTx(p *sentPayment, amount any, refersTo, input map[string]any) error {
	in, err := s.Office.append(map[string]any{"kind": "intent", "operation": "transfer", "action": shop.PaymentAction,
		"role": "service", "system": s.system(), "via": s.via(), "outcome": "pending", "input": input,
		"amount": amount, "refers_to": refersTo})
	if err != nil {
		return err
	}
	seq, _ := entry.Int(in["seq"])
	p.txs = append(p.txs, sentTx{seq: seq, hash: p.hash})
	return nil
}

// raiseFee signs a payment the chain does not show again, at today's fee, when the base fee has grown
// past what its transaction offers: the chain would not take it, and every later payment waits for
// its number. The payment itself stays the same, and only one of its transactions can go through.
func (s *Shop) raiseFee(p *sentPayment, tip, maxFee *big.Int) error {
	tx, _, err := eth.DecodeTx(hexBytes(p.raw))
	if err != nil {
		return err
	}
	base := new(big.Int).Sub(maxFee, tip)
	base.Rsh(base, 1) // gas offers twice the base fee, and the tip
	if base.Add(base, tx.MaxPriorityFeePerGas).Cmp(tx.MaxFeePerGas) <= 0 {
		return nil
	}
	// Nodes take a replacement only when both of its fees are at least a tenth higher.
	atLeast := func(now, was *big.Int) *big.Int {
		least := new(big.Int).Add(was, new(big.Int).Div(was, big.NewInt(10)))
		if least.Add(least, big.NewInt(1)); now.Cmp(least) > 0 {
			return now
		}
		return least
	}
	tx.MaxPriorityFeePerGas, tx.MaxFeePerGas = atLeast(tip, tx.MaxPriorityFeePerGas), atLeast(maxFee, tx.MaxFeePerGas)
	raw, hash, err := s.Wallet.Checkout.Sign(tx)
	if err != nil {
		return err
	}
	last := p.txs[len(p.txs)-1].seq
	old := s.Office.Store.All()[last]
	was, _ := old["input"].(map[string]any)
	input := maps.Clone(was)
	next := *p
	next.hash, next.raw = eth.Hex(hash), eth.Hex(raw)
	input["tx_hash"], input["signed_tx"], input["replaces_seq"] = next.hash, next.raw, last
	if err := s.logTx(&next, old["amount"], map[string]any{"seq": last, "relation": "supersedes"}, input); err != nil {
		return err
	}
	*p = next
	return nil
}

// send broadcasts a logged payment. An error decides nothing: the node may have it already, and
// SettlePending sends it again until the chain shows it.
func (s *Shop) send(p *sentPayment) {
	s.RPC.SendRaw(hexBytes(p.raw))
}

// settlePayment writes a submitted payment's result once its transaction is as deep in the chain as
// Watch asks of a transfer. Until then the chain can still drop it, so one that shows in no block is
// sent again: later payments are numbered after it and wait for it. raise raises its fee if need be.
func (s *Shop) settlePayment(p *sentPayment, raise func(*sentPayment) error) error {
	var r *eth.Receipt
	var mined sentTx
	for _, t := range p.txs {
		got, err := s.RPC.Receipt(t.hash)
		if err != nil {
			return err
		}
		if got != nil {
			r, mined = got, t
		}
	}
	if r == nil {
		err := raise(p)
		s.send(p)
		return err
	}
	p.hash = mined.hash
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
		// The signed transaction is public before it is mined, so anyone can hand the buyer's
		// authorization in first. Then this transaction fails although the money moved.
		payer, err := eth.ParseAddress(p.payer)
		if err != nil {
			return err
		}
		if p.used, err = s.RPC.AuthorizationUsed(s.Token, payer, OrderNonce(p.orderID)); err != nil {
			return err
		}
		p.outcome, out["error"] = "failure", "the transaction reverted: no money moved"
		if p.used {
			out["authorization_used"] = true
			out["error"] = "the transaction reverted: the buyer's authorization was already used by another transaction, which moved the money unless it was a cancellation; the order's own entries say what was received"
		}
	}
	result := func(t sentTx, outcome string, out map[string]any) error {
		_, err := s.Office.append(map[string]any{"kind": "result", "operation": "transfer", "action": shop.PaymentAction,
			"role": "service", "system": s.system(), "via": s.via(), "outcome": outcome, "reference": t.hash,
			"refers_to": map[string]any{"seq": t.seq, "relation": "completes"}, "output": out})
		return err
	}
	// The one the chain took comes last: it settles the payment, and the others are then not looked at again.
	for _, t := range p.txs {
		if t.seq == mined.seq || t.closed {
			continue
		}
		if err := result(t, "other", map[string]any{"order_id": p.orderID, "tx_hash": t.hash, "mined_instead": mined.hash,
			"detail": "the chain took the same payment at another fee"}); err != nil {
			return err
		}
	}
	return result(mined, p.outcome, out)
}

// SettlePending follows every submitted payment that has no result yet, sending again, in order,
// those the chain does not show: a broadcast can be lost, and the office can stop right after
// writing the intent.
func (s *Shop) SettlePending() error {
	if s.Wallet == nil {
		return nil
	}
	s.Wallet.settleMu.Lock()
	defer s.Wallet.settleMu.Unlock()
	tip, maxFee, funded, err := s.gas() // keeps the balance in /identity current, too
	errs := []error{err}
	raise := func(p *sentPayment) error {
		if !funded { // nor when the fees could not be read
			return nil
		}
		return s.raiseFee(p, tip, maxFee)
	}
	for _, p := range readSent(s.Office.Store.All()) {
		if p.outcome != "" {
			continue
		}
		errs = append(errs, s.settlePayment(p, raise))
	}
	return errors.Join(errs...)
}

// paymentStatus adds the order's latest submitted payment to its public view.
func paymentStatus(all []entry.Entry, id string, view map[string]any) {
	for _, p := range readSent(all) {
		if p.orderID == id {
			view["payment"] = map[string]any{"state": p.state(), "tx_hash": p.hash, "payer": p.payer}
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
