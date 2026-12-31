package office

import (
	"fmt"
	"math/big"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/shop"
)

// Sweeping moves a paid order's USDC from its one-off address into the treasury, an account the
// office derives inside the TEE. The order address holds no ETH, so it signs an EIP-3009
// "transfer with authorization" and the treasury submits it, paying the gas.
//
//   - The destination is always the treasury; nothing here takes an address from anyone.
//   - Each order has one authorization nonce, keccak256("coeternal/shop/sweep/v1/" + order id).
//     The token accepts a nonce once, so a retried or repeated sweep can never pay twice.
//   - Intent before acting, result after: the result names the transaction, or says why not.
//   - Late payments to expired orders are not swept; what happens to them is a policy question.

const SweepAction = "shop sweep"

// MaxSweepAttempts bounds failed sweeps per order before the office stops trying on its own.
const MaxSweepAttempts = 3

// TreasuryDomain is the key derivation domain of the treasury account.
const TreasuryDomain = "coeternal/company/treasury/v1"

func sweepNonce(orderID string) [32]byte {
	var n [32]byte
	copy(n[:], eth.Keccak256([]byte("coeternal/shop/sweep/v1/"+orderID)))
	return n
}

// TreasuryEvidence is the treasury's entry in the startup attestation's accounts.
func (s *Shop) TreasuryEvidence() map[string]any {
	return map[string]any{"purpose": "treasury", "address": s.Treasury.Hex(), "public_key": s.Treasury.PublicKey(),
		"key_domain": TreasuryDomain, "chain_id": s.ChainID}
}

type sweepState struct {
	openIntent int // seq of an intent with no result yet, or -1
	succeeded  bool
	failures   int
	plan       map[string]any
}

func readSweeps(all []entry.Entry) map[string]*sweepState {
	out := map[string]*sweepState{}
	byIntent := map[int]string{}
	for _, e := range all {
		if e["action"] != SweepAction || e["role"] != "service" {
			continue
		}
		seq, _ := entry.Int(e["seq"])
		switch e["kind"] {
		case "intent":
			in, _ := e["input"].(map[string]any)
			id := entry.Str(in["order_id"])
			st := out[id]
			if st == nil {
				st = &sweepState{openIntent: -1}
				out[id] = st
			}
			st.plan = in
			st.openIntent = seq
			byIntent[seq] = id
		case "result":
			r, _ := e["refers_to"].(map[string]any)
			is, _ := entry.Int(r["seq"])
			if st := out[byIntent[is]]; st != nil {
				st.openIntent = -1
				if e["outcome"] == "success" {
					st.succeeded = true
				} else {
					st.failures++
				}
			}
		}
	}
	return out
}

func (s *Shop) setTreasury(kv ...any) {
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	if s.treasuryStatus == nil {
		s.treasuryStatus = map[string]any{}
	}
	for i := 0; i+1 < len(kv); i += 2 {
		s.treasuryStatus[kv[i].(string)] = kv[i+1]
	}
}

// Sweep moves the USDC of every paid, unswept order into the treasury, one order at a time.
func (s *Shop) Sweep() error {
	if s.Treasury == nil || s.DomainSeparator == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.testChain(); err != nil {
		return err
	}
	all := s.Office.Store.All()
	sweeps := readSweeps(all)
	for _, o := range readOrders(all) {
		if o.resultSeq < 0 || o.outcome != "success" {
			continue
		}
		st := sweeps[o.id]
		if st == nil {
			st = &sweepState{openIntent: -1}
		}
		if st.succeeded || (st.openIntent < 0 && st.failures >= MaxSweepAttempts) {
			continue
		}
		if err := s.sweepOne(o, st); err != nil {
			return err
		}
	}
	if bal, err := s.RPC.TokenBalance(s.Token, s.Treasury.Address); err == nil {
		s.setTreasury("balance_usdc", shop.FormatUSDC(bal))
	}
	return nil
}

func (s *Shop) sweepOne(o *order, st *sweepState) error {
	if !s.bound(o) {
		return fmt.Errorf("unbound shop order")
	}
	if st.openIntent >= 0 {
		// A lost reply or interrupted dispatch is resolved by hash only.
		// A used nonce can also mean cancelled. It never proves a transfer.
		return s.confirmSweep(o, st.openIntent, st.plan)
	}
	acct, err := s.orderAccount(o.id)
	if err != nil {
		return err
	}
	nonce := sweepNonce(o.id)
	used, err := s.RPC.AuthorizationUsed(s.Token, acct.Address, nonce)
	if err != nil {
		return err
	}
	bal, err := s.RPC.TokenBalance(s.Token, acct.Address)
	if err != nil {
		return err
	}
	if used || bal.Cmp(o.amount) < 0 {
		return fmt.Errorf("sweep needs reconciliation")
	}
	// Excess or later deposits are never swept as price.
	bal = o.amount
	// Gas: the treasury pays. Leave room for Base's L1 data fee: require three times the estimate.
	tip, err1 := s.RPC.PriorityFee()
	base, err2 := s.RPC.BaseFee()
	ethBal, err3 := s.RPC.Balance(s.Treasury.Address)
	if err1 != nil || err2 != nil || err3 != nil {
		return fmt.Errorf("reading gas prices or the treasury balance")
	}
	maxFee := new(big.Int).Add(new(big.Int).Mul(base, big.NewInt(2)), tip)
	need := new(big.Int).Mul(maxFee, big.NewInt(3*120000))
	s.setTreasury("address", s.Treasury.Hex(), "balance_eth", eth.FormatEther(ethBal))
	if ethBal.Cmp(need) < 0 {
		s.setTreasury("note", fmt.Sprintf("unfunded for gas: send at least %s ETH on %s to %s",
			eth.FormatEther(need), ChainName(s.ChainID), s.Treasury.Hex()))
		return nil
	}
	s.setTreasury("note", nil)
	validBefore := s.now().Add(time.Hour).Unix()
	ta := &eth.TransferAuthorization{From: acct.Address, To: s.Treasury.Address, Value: bal,
		ValidAfter: big.NewInt(0), ValidBefore: big.NewInt(validBefore), Nonce: nonce}
	if err := acct.SignTransferAuthorization(ta, s.DomainSeparator); err != nil {
		return err
	}
	data := ta.Calldata()
	gas, err := s.RPC.EstimateGas(s.Treasury.Address, s.Token, data)
	if err != nil {
		return err
	}
	if gas == 0 || gas > 120000 {
		return fmt.Errorf("unexpected gas estimate")
	}
	txNonce, err := s.RPC.PendingNonce(s.Treasury.Address)
	if err != nil {
		return err
	}
	tx := &eth.Tx{ChainID: s.ChainID, Nonce: txNonce, MaxPriorityFeePerGas: tip, MaxFeePerGas: maxFee,
		Gas: gas * 12 / 10, To: s.Token, Value: new(big.Int), Data: data}
	raw, hash, err := s.Treasury.Sign(tx)
	if err != nil {
		return err
	}
	h := eth.Hex(hash)
	plain, err := jcs.Plain(map[string]any{"order_id": o.id, "order_seq": o.seq, "tx_hash": h, "from": acct.Hex(), "to": s.Treasury.Hex(),
		"token": eth.ChecksumAddress(s.Token), "amount_base_units": bal.String(),
		"method": "transferWithAuthorization (EIP-3009), submitted by the treasury",
		"nonce":  eth.Hex(nonce[:]), "valid_before": validBefore})
	if err != nil {
		return err
	}
	ref, err := jcs.Hash(plain)
	if err != nil {
		return err
	}
	in, err := s.Office.append(map[string]any{"kind": "intent", "operation": "transfer", "action": SweepAction,
		"role": "service", "system": s.system(), "via": s.via(), "outcome": "pending",
		"amount": shop.FormatUSDC(bal) + " " + s.TokenName + " (testnet)", "reference": ref, "input": plain})
	if err != nil {
		return err
	}
	intentSeq, _ := entry.Int(in["seq"])

	if reply, err := s.RPC.SendRaw(raw); err != nil || reply != h {
		return fmt.Errorf("sweep reply uncertain, original transaction retained")
	}
	return s.confirmSweep(o, intentSeq, plain.(map[string]any))
}

func (s *Shop) confirmSweep(o *order, seq int, plan map[string]any) error {
	h := entry.Str(plan["tx_hash"])
	if len(h) != 66 || plan["order_id"] != o.id || plan["to"] != s.Treasury.Hex() || plan["token"] != eth.ChecksumAddress(s.Token) ||
		plan["amount_base_units"] != o.amount.String() || plan["from"] != eth.ChecksumAddress(o.payTo) {
		return fmt.Errorf("sweep receipt needs manual reconciliation")
	}
	r, err := s.RPC.Receipt(h)
	if err != nil || r == nil || r.TransactionHash != h || r.Status != "0x1" && r.Status != "0x0" {
		return fmt.Errorf("sweep receipt unresolved")
	}
	out := map[string]any{"tx_hash": h, "explorer": explorer(s.ChainID) + h, "from": plan["from"], "to": plan["to"], "amount_base_units": plan["amount_base_units"], "submitted_by": s.Treasury.Hex(),
		"block_number": r.BlockNumber, "fee_eth": eth.FormatEther(r.Fee()), "status": r.Status}
	if r.Status == "0x0" {
		out["error"] = "the transaction reverted"
		return s.sweepResult(seq, "failure", out, h)
	}
	b, err := eth.ParseQuantity(r.BlockNumber)
	if err != nil || !b.IsUint64() || b.Uint64() < o.fromBlock {
		return fmt.Errorf("wrong sweep block")
	}
	rows, err := s.RPC.TransfersTo(s.Token, [][20]byte{s.Treasury.Address}, b.Uint64(), b.Uint64())
	if err != nil {
		return err
	}
	for _, l := range rows {
		if !l.Removed && l.TransactionHash == h {
			_, to, _, n, e := s.transfer(l, b.Uint64(), b.Uint64())
			if e == nil && to == s.Treasury.Address && addressFromTopic(l.Topics[1]) == plan["from"] && n.Cmp(o.amount) == 0 {
				return s.sweepResult(seq, "success", out, h)
			}
		}
	}
	return fmt.Errorf("sweep missing exact transfer evidence")
}

func (s *Shop) sweepResult(intentSeq int, outcome string, out map[string]any, ref string) error {
	e := map[string]any{"kind": "result", "operation": "transfer", "action": SweepAction, "role": "service",
		"system": s.system(), "via": s.via(), "outcome": outcome,
		"refers_to": map[string]any{"seq": intentSeq, "relation": "completes"}, "output": out}
	if ref != "" {
		e["reference"] = ref
	}
	_, err := s.Office.append(e)
	return err
}
