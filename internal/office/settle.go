package office

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"

	"github.com/Coeternal-LLC/director-office/internal/entry"
	"github.com/Coeternal-LLC/director-office/internal/eth"
	"github.com/Coeternal-LLC/director-office/internal/jcs"
)

// Each treasury nonce has one signed transaction on disk before any broadcast.
// Both checkout and sweep hold Shop.mu while allocating it.
const treasuryAction = "treasury transaction"
const checkoutGasLimit = 150000
const checkoutFeeCapWei = 2000000000000 // 0.000002 test ETH in execution gas per order

func OrderNonce(id string) [32]byte { return sha256.Sum256([]byte("coeternal/x402/order/" + id)) }

type treasuryTx struct {
	key, hash, file string
	nonce           uint64
}

func (s *Shop) treasuryHistory() []treasuryTx {
	var txs []treasuryTx
	for _, e := range s.Office.Store.All() {
		if e["action"] != treasuryAction || e["kind"] != "intent" || e["role"] != "service" {
			continue
		}
		in, _ := e["input"].(map[string]any)
		n, _ := entry.Int(in["nonce"])
		txs = append(txs, treasuryTx{entry.Str(in["key"]), entry.Str(in["tx_hash"]), entry.Str(in["file"]), uint64(n)})
	}
	return txs
}

func (s *Shop) broadcast(t treasuryTx) error {
	record, err := s.Vault.Load(t.file)
	if err != nil {
		return err
	}
	raw, err := hex.DecodeString(entry.Str(record["signed_tx"]))
	if err != nil || eth.Hex(eth.Keccak256(raw)) != t.hash {
		return fmt.Errorf("stored treasury transaction hash mismatch")
	}
	hash, err := s.RPC.SendRaw(raw)
	if err != nil || hash != t.hash {
		return fmt.Errorf("treasury submission awaiting reconciliation")
	}
	return nil
}

// Reconcile missing pending nonces in order, including after restart or mempool eviction.
func (s *Shop) treasuryNonce(history []treasuryTx) (uint64, error) {
	n, err := s.RPC.PendingNonce(s.Treasury.Address)
	if err != nil {
		return 0, err
	}
	for _, t := range history {
		if t.nonce < n {
			continue
		}
		if t.nonce != n {
			return 0, fmt.Errorf("treasury nonce gap")
		}
		if err := s.broadcast(t); err != nil {
			return 0, err
		}
		n, err = s.RPC.PendingNonce(s.Treasury.Address)
		if err != nil || n <= t.nonce {
			return 0, fmt.Errorf("waiting for treasury transaction acceptance")
		}
	}
	return n, nil
}

func (s *Shop) submitTreasury(key string, tx *eth.Tx) (string, error) {
	history := s.treasuryHistory()
	for _, t := range history {
		if t.key == key {
			if _, err := s.treasuryNonce(history); err != nil {
				return t.hash, err
			}
			return t.hash, nil
		}
	}
	n, err := s.treasuryNonce(history)
	if err != nil {
		return "", err
	}
	tx.Nonce = n
	raw, hash, err := s.Treasury.Sign(tx)
	if err != nil {
		return "", err
	}
	file, err := randomHex(8)
	if err != nil {
		return "", err
	}
	if err = s.Vault.Save(file, map[string]any{"signed_tx": hex.EncodeToString(raw)}); err != nil {
		return "", err
	}
	t := treasuryTx{key, eth.Hex(hash), file, n}
	in, err := jcs.Plain(map[string]any{"key": key, "tx_hash": t.hash, "nonce": n, "file": file})
	if err != nil {
		return "", err
	}
	ref, err := jcs.Hash(in)
	if err != nil {
		return "", err
	}
	_, err = s.Office.append(map[string]any{"kind": "intent", "role": "service", "operation": "transfer", "action": treasuryAction, "outcome": "pending", "system": s.system(), "via": s.via(), "input": in, "reference": ref})
	if err != nil {
		return "", err
	}
	return t.hash, s.broadcast(t)
}

func (s *Shop) SettleOrder(id string, a *eth.TransferAuthorization) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ChainID != 84532 || s.Treasury == nil || len(s.DomainSeparator) != 32 {
		return "", fmt.Errorf("staging treasury settlement unavailable")
	}
	var order *order
	for _, o := range readOrders(s.Office.Store.All()) {
		if o.id == id {
			order = o
			break
		}
	}
	if order == nil || order.resultSeq >= 0 {
		return "", &UserError{"order is closed"}
	}
	now := s.now().Unix()
	if a.To != order.payTo || a.Value.Cmp(order.amount) != 0 || a.Nonce != OrderNonce(id) || a.ValidAfter.Int64() != 0 || !a.ValidBefore.IsInt64() || a.ValidBefore.Int64() <= now || a.ValidBefore.Int64() > order.expiresAt.Unix() || a.ValidBefore.Int64() > now+305 {
		return "", &UserError{"authorization does not match the open order or deadline"}
	}
	signer, err := a.Signer(s.DomainSeparator)
	if err != nil || signer != a.From {
		return "", &UserError{"invalid USDC authorization signature"}
	}
	key := "checkout/" + id
	for _, t := range s.treasuryHistory() {
		if t.key == key {
			r, err := s.RPC.Receipt(t.hash)
			if err != nil {
				return t.hash, err
			}
			if r != nil && r.Status != "0x1" {
				return t.hash, &UserError{"treasury transaction reverted"}
			}
			return s.submitTreasury(key, nil)
		}
	}
	bal, err := s.RPC.TokenBalance(s.Token, order.payTo)
	if err != nil {
		return "", err
	}
	if bal.Sign() != 0 {
		return "", &UserError{"order has an incoming payment; check order status"}
	}
	data := a.Calldata()
	gas, err := s.RPC.EstimateGas(s.Treasury.Address, s.Token, data)
	if err != nil {
		return "", &UserError{"USDC transfer simulation failed"}
	}
	if gas == 0 || gas > checkoutGasLimit*10/12 {
		return "", fmt.Errorf("checkout gas estimate outside staging limit")
	}
	gas = gas * 12 / 10
	tip, err := s.RPC.PriorityFee()
	if err != nil {
		return "", err
	}
	base, err := s.RPC.BaseFee()
	if err != nil {
		return "", err
	}
	fee := new(big.Int).Add(new(big.Int).Mul(base, big.NewInt(2)), tip)
	cost := new(big.Int).Mul(fee, new(big.Int).SetUint64(gas))
	if cost.Cmp(big.NewInt(checkoutFeeCapWei)) > 0 {
		return "", fmt.Errorf("checkout fee exceeds staging cap")
	}
	ethBal, err := s.RPC.Balance(s.Treasury.Address)
	if err != nil {
		return "", err
	}
	if ethBal.Cmp(new(big.Int).Mul(cost, big.NewInt(3))) < 0 {
		return "", fmt.Errorf("treasury needs test ETH for settlement")
	}
	return s.submitTreasury(key, &eth.Tx{ChainID: s.ChainID, MaxPriorityFeePerGas: tip, MaxFeePerGas: fee, Gas: gas, To: s.Token, Value: new(big.Int), Data: data})
}

// Record mined outcomes and recover any transaction saved before a failed broadcast.
// Called by the background shop loop under the same lock as checkout submission.
func (s *Shop) reconcileTreasury() error {
	all := s.Office.Store.All()
	closed := map[int]bool{}
	for _, e := range all {
		if e["action"] == treasuryAction && e["kind"] == "result" {
			ref, _ := e["refers_to"].(map[string]any)
			seq, ok := entry.Int(ref["seq"])
			if ok {
				closed[seq] = true
			}
		}
	}
	for _, e := range all {
		if e["action"] != treasuryAction || e["kind"] != "intent" {
			continue
		}
		seq, _ := entry.Int(e["seq"])
		if closed[seq] {
			continue
		}
		in, _ := e["input"].(map[string]any)
		h := entry.Str(in["tx_hash"])
		r, err := s.RPC.Receipt(h)
		if err != nil {
			return err
		}
		if r == nil {
			_, err = s.treasuryNonce(s.treasuryHistory())
			return err
		}
		outcome := "failure"
		if r.Status == "0x1" {
			outcome = "success"
		}
		_, err = s.Office.append(map[string]any{"kind": "result", "operation": "transfer", "action": treasuryAction, "role": "service", "system": s.system(), "via": s.via(), "outcome": outcome, "reference": h, "refers_to": map[string]any{"seq": seq, "relation": "completes"}, "output": map[string]any{"tx_hash": h, "block": r.BlockNumber, "fee_eth": eth.FormatEther(r.Fee())}})
		if err != nil {
			return err
		}
	}
	return nil
}
