package treasury

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math/big"
	"slices"
	"strings"

	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
	"github.com/Coeternal-LLC/director-office/go/internal/treasury/rail"
)

// Only same-owner, empty-calldata native ETH withdrawals. The external
// wallets sign EIP-1559 transactions. We reconstruct every field locally.
const (
	passer          = "0x4200000000000000000000000000000000000016"
	portal          = "0x49048044D57e1C92A77f79988d21Fa8fAF74E97e"
	withdrawalTuple = "(uint256,address,address,uint256,uint256,bytes)"
)

type bridgeRoute struct {
	ID        string `json:"id"`
	Source    string `json:"source"`
	Target    string `json:"destination"`
	Relayer   string `json:"relayer"`
	Ownership string `json:"ownership"`
	L1        string `json:"ethereum_rpc"`
	L2        string `json:"base_rpc"`
	Passer    string `json:"passer_sha256"`
	Portal    string `json:"portal_sha256"`
	Wei       int64  `json:"amount_wei"`
	MaxFee    int64  `json:"fee_budget_wei"`
	Forward   int64  `json:"forward_gas"`
	Forced    int64  `json:"forced_gas"` // Zero disables forced inclusion.
}
type envelope struct {
	Gas   int64  `json:"gas"`
	Fee   int64  `json:"max_fee"`
	Tip   int64  `json:"tip"`
	Nonce int64  `json:"nonce"`
	V     int64  `json:"parity"`
	R     string `json:"r"`
	S     string `json:"s"`
	Hash  string `json:"transaction"`
}
type crossing struct {
	Surplus    *surplus  `json:"surplus,omitempty"`
	Stage      string    `json:"stage"`
	Clearance  string    `json:"clearance"`
	Tx         *envelope `json:"signed,omitempty"`
	Deposit    string    `json:"forced_deposit,omitempty"`
	Base       string    `json:"base_transaction,omitempty"`
	Nonce      string    `json:"message_nonce,omitempty"`
	Game       int64     `json:"game_index,omitempty"`
	Checkpoint int64     `json:"output_block,omitempty"`
	Proved     string    `json:"prove_transaction,omitempty"`
	Final      string    `json:"final_transaction,omitempty"`
}

func bridge(j e.Job) (any, error) {
	var p bridgeRoute
	var x crossing
	if e.Decode(j.Routes["bridge"], &p) != nil || e.Decode(j.Body, &x) != nil || p.ID != j.ID || p.L1 == p.L2 ||
		!e.Digest(p.Ownership) || !e.Digest(p.Portal) || !e.Digest(p.Passer) || !e.Digest(x.Clearance) ||
		p.Source == p.Target || p.Target == p.Relayer || p.Forward <= 0 || p.Forward > 1000000 || p.Forced < 0 || p.Forced > 5000000 ||
		p.Wei <= 0 || p.MaxFee <= 0 || p.Wei > e.Max-p.MaxFee {
		return nil, e.Denied
	}
	for _, who := range []string{p.Source, p.Target, p.Relayer} {
		a, err := rail.Address(who)
		if err != nil || strings.EqualFold(who, passer) || strings.EqualFold(who, portal) || bytes.Equal(a[:18], make([]byte, 18)) {
			return nil, e.Denied
		}
	}
	if x.Surplus != nil && (x.Stage != "verify" || x.Surplus.inventory(p.Wei) < 0) {
		return nil, e.Denied
	}
	op, unit, cost := "bridge_"+x.Stage, "wei", p.MaxFee
	roles := []string{"authority", "review", "observer"}
	switch x.Stage {
	case "initiate", "force":
		if x.Base != "" || x.Deposit != "" || x.Nonce != "" || x.Stage == "force" && p.Forced == 0 {
			return nil, e.Denied
		}
		if x.Stage == "force" {
			roles = append(roles, "forced_inclusion")
		}
		op = "bridge_start" // Ordinary and forced initiation consume the same ID.
		cost += p.Wei
	case "prove", "finalize", "verify":
		if !rail.TxID(x.Base) || !rail.TxID(x.Nonce) || x.Deposit != "" && (!rail.TxID(x.Deposit) || p.Forced == 0) {
			return nil, e.Denied
		}
		if x.Stage == "prove" {
			if x.Checkpoint <= 0 || x.Checkpoint > e.Max || x.Game < 0 || x.Game > e.Max {
				return nil, e.Denied
			}
		} else if !rail.TxID(x.Proved) {
			return nil, e.Denied
		}
		if x.Stage == "verify" {
			if x.Tx != nil || !rail.TxID(x.Final) {
				return nil, e.Denied
			}
			unit, cost = "", 0
		}
	default:
		return nil, e.Denied
	}
	if x.Stage != "prove" && (x.Game != 0 || x.Checkpoint != 0) || x.Stage != "verify" && x.Final != "" ||
		x.Stage != "verify" && x.Stage != "finalize" && x.Proved != "" || x.Stage != "verify" && !x.Tx.valid(p.MaxFee) {
		return nil, e.Denied
	}
	return j.Do("3.10", op, unit, cost, roles, func(id string) (any, error) {
		return p.process(j, id, x, rail.RPC{URL: p.L1, Client: rail.Transport()}, rail.RPC{URL: p.L2, Client: rail.Transport()})
	})
}
func (s *envelope) valid(max int64) bool {
	return s != nil && s.Gas >= 21000 && s.Gas <= 5000000 && s.Tip > 0 && s.Fee >= s.Tip && s.Fee <= max/s.Gas && s.Nonce >= 0 && s.Nonce <= e.Max &&
		(s.V == 0 || s.V == 1) && rail.TxID(s.R) && rail.TxID(s.S) && rail.TxID(s.Hash)
}
func (s envelope) pack(chain, value int64, sender, to string, data []byte) ([]byte, error) {
	addr, _ := eth.ParseAddress(to)
	tx := eth.Tx{ChainID: uint64(chain), Gas: uint64(s.Gas), Nonce: uint64(s.Nonce), MaxPriorityFeePerGas: big.NewInt(s.Tip), MaxFeePerGas: big.NewInt(s.Fee), To: addr, Value: big.NewInt(value), Data: data}
	raw := append([]byte{2}, eth.RLP([]any{big.NewInt(chain), big.NewInt(s.Nonce), tx.MaxPriorityFeePerGas, tx.MaxFeePerGas, big.NewInt(s.Gas), addr[:], tx.Value, data, []any{},
		big.NewInt(s.V), new(big.Int).SetBytes(unhex(s.R)), new(big.Int).SetBytes(unhex(s.S))})...)
	from, err := eth.Sender(raw, &tx)
	if err != nil || eth.ChecksumAddress(from) != sender || eth.Hex(eth.Keccak256(raw)) != s.Hash {
		return nil, e.Denied
	}
	return raw, nil
}

func (p bridgeRoute) process(j e.Job, id string, x crossing, l1, l2 rail.RPC) (any, error) {
	ctx := j.Context
	code := func(r rail.RPC, account, expected string) bool {
		var s string
		return r.Call(ctx, "eth_getCode", []any{account, "latest"}, &s) == nil && (expected == "" && s == "0x" || len(unhex(s)) > 0 && e.SHA(unhex(s)) == expected)
	}
	n1, err := l1.Quantity(ctx, "eth_chainId")
	n2, err2 := l2.Quantity(ctx, "eth_chainId")
	if err != nil || err2 != nil || n1 != 1 || n2 != rail.Chain || !code(l1, portal, p.Portal) || !code(l2, passer, p.Passer) ||
		!code(l1, p.Target, "") || !code(l1, p.Relayer, "") || !code(l2, p.Source, "") {
		return nil, e.Denied
	}
	chain, who, to, value, rpc := int64(1), p.Relayer, portal, int64(0), l1
	data := p.initData()
	switch x.Stage {
	case "initiate":
		chain, who, to, value, rpc = rail.Chain, p.Source, passer, p.Wei, l2
	case "force":
		balance, err := l2.Quantity(ctx, "eth_getBalance", p.Source, "latest")
		if err != nil || balance < uint64(p.Wei) || !code(l1, p.Source, "") {
			return nil, e.Denied
		}
		who = p.Source
		data = join(sel("depositTransaction(address,uint256,uint64,bool,bytes)"), address(passer), word(p.Wei), word(p.Forced), word(0), word(160), dynamic(data))
	default:
		inner := join(unhex(x.Nonce), address(p.Source), address(p.Target), word(p.Wei), word(p.Forward), word(192), word(0))
		height, err := p.checkEvidence(j, x, inner, l1, l2)
		if err != nil {
			return nil, err
		}
		if x.Stage == "verify" {
			return map[string]any{"status": "credited", "amount_wei": p.Wei, "transaction": x.Final}, nil
		}
		if x.Stage == "prove" {
			if x.Checkpoint < int64(height) {
				return nil, e.Denied
			}
			data, err = x.proof(j, inner, l2)
			if err != nil {
				return nil, err
			}
		} else {
			data = join(sel("finalizeWithdrawalTransaction("+withdrawalTuple+")"), word(32), inner)
		}
	}
	return x.Tx.dispatch(j, id, rpc, chain, value, p.MaxFee, who, to, data, "0x")
}

func (s envelope) dispatch(j e.Job, id string, rpc rail.RPC, chain, value, maxFee int64, who, to string, data []byte, expected string) (any, error) {
	ctx := j.Context
	if !s.valid(maxFee) || value < 0 || maxFee <= 0 || value > e.Max-maxFee {
		return nil, e.Denied
	}
	raw, err := s.pack(chain, value, who, to, data)
	if err != nil {
		return nil, e.Denied
	}
	defer clear(raw)
	for _, tag := range []string{"latest", "pending"} {
		n, err := rpc.Quantity(ctx, "eth_getTransactionCount", who, tag)
		if err != nil || n != uint64(s.Nonce) {
			return nil, e.Denied
		}
	}
	balance, err := rpc.Quantity(ctx, "eth_getBalance", who, "latest")
	// On Base the L1 data fee is not capped by the EIP-1559 transaction.
	// Restrict the entire isolated source balance on that chain.
	if err != nil || balance < uint64(value+s.Gas*s.Fee) || chain == rail.Chain && balance > uint64(value+maxFee) {
		return nil, e.Denied
	}
	var result string
	params := map[string]string{"from": who, "to": to, "data": eth.Hex(data), "value": fmt.Sprintf("0x%x", value), "gas": fmt.Sprintf("0x%x", s.Gas)}
	if rpc.Call(ctx, "eth_call", []any{params, "latest"}, &result) != nil || result != expected || j.Current(id) != nil {
		return nil, e.Denied
	}
	if rpc.Call(ctx, "eth_sendRawTransaction", []any{eth.Hex(raw)}, &result) != nil || result != s.Hash {
		return nil, e.Uncertain
	}
	return map[string]any{"status": "submitted", "transaction": result}, nil
}
func word(n int64) []byte         { return big.NewInt(n).FillBytes(make([]byte, 32)) }
func address(s string) []byte     { a, _ := eth.ParseAddress(s); return join(make([]byte, 12), a[:]) }
func sel(s string) []byte         { return eth.Keccak256([]byte(s))[:4] }
func join(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
func unhex(s string) []byte {
	if !strings.HasPrefix(s, "0x") {
		return nil
	}
	b, err := hex.DecodeString(s[2:])
	if err != nil {
		return nil
	}
	return b
}
func dynamic(b []byte) []byte { return join(word(int64(len(b))), b, make([]byte, (32-len(b)%32)%32)) }
func (p bridgeRoute) initData() []byte {
	return join(sel("initiateWithdrawal(address,uint256,bytes)"), address(p.Target), word(p.Forward), word(96), word(0))
}

// The approved portal checks inclusion via eth_call and the actual transaction.
// An approved observer must independently assess the dispute game and proxy.
func (x crossing) proof(j e.Job, inner []byte, l2 rail.RPC) ([]byte, error) {
	slot := eth.Hex(eth.Keccak256(eth.Keccak256(inner), word(0)))
	var checkpoint, head struct{ Number, Hash, StateRoot, WithdrawalsRoot string }
	var proof struct {
		Address, StorageHash string
		StorageProof         []struct {
			Key, Value string
			Proof      []string
		}
	}
	tag := fmt.Sprintf("0x%x", x.Checkpoint)
	if l2.Call(j.Context, "eth_getBlockByNumber", []any{"finalized", false}, &head) != nil ||
		l2.Call(j.Context, "eth_getBlockByNumber", []any{tag, false}, &checkpoint) != nil || checkpoint.Number != tag ||
		!rail.TxID(checkpoint.Hash) || !rail.TxID(checkpoint.StateRoot) || !rail.TxID(head.Hash) {
		return nil, e.Denied
	}
	n, err := rail.Number(head.Number)
	if err != nil || n < uint64(x.Checkpoint) || n == uint64(x.Checkpoint) && head.Hash != checkpoint.Hash ||
		l2.Call(j.Context, "eth_getProof", []any{passer, []string{slot}, tag}, &proof) != nil ||
		!strings.EqualFold(proof.Address, passer) || !rail.TxID(proof.StorageHash) || len(proof.StorageProof) != 1 ||
		checkpoint.WithdrawalsRoot != "" && checkpoint.WithdrawalsRoot != proof.StorageHash {
		return nil, e.Denied
	}
	storage := proof.StorageProof[0]
	size := int64(len(storage.Proof))
	if storage.Key != slot || storage.Value != "0x1" || size == 0 || size > 128 {
		return nil, e.Denied
	}
	offsets := word(size)
	var nodes []byte
	for _, v := range storage.Proof {
		b := unhex(v)
		if len(b) == 0 || len(b) > 4096 {
			return nil, e.Denied
		}
		offsets = append(offsets, word(32*size+int64(len(nodes)))...)
		nodes = append(nodes, dynamic(b)...)
	}
	data := join(sel("proveWithdrawalTransaction("+withdrawalTuple+",uint256,(bytes32,bytes32,bytes32,bytes32),bytes[])"),
		word(224), word(x.Game), word(0), unhex(checkpoint.StateRoot), unhex(proof.StorageHash), unhex(checkpoint.Hash), word(224+int64(len(inner))), inner, offsets, nodes)
	if len(data) > 65536 {
		return nil, e.Denied
	}
	return data, nil
}
func event(r rail.Receipt, contract, name string, topics []string, data []byte) (uint64, error) {
	want := append([]string{eth.Hex(eth.Keccak256([]byte(name)))}, topics...)
	found := false
	var index uint64
	for _, l := range r.Logs {
		if !strings.EqualFold(l.Address, contract) || len(l.Topics) == 0 || l.Topics[0] != want[0] {
			continue
		}
		i, err := rail.Number(l.LogIndex)
		if found || err != nil || !slices.Equal(l.Topics, want) || l.Data != eth.Hex(data) {
			return 0, e.Uncertain
		}
		found, index = true, i
	}
	if !found {
		return 0, e.Uncertain
	}
	return index, nil
}

func (p bridgeRoute) checkEvidence(j e.Job, x crossing, inner []byte, l1, l2 rail.RPC) (uint64, error) {
	from, to, by := eth.Hex(address(p.Source)), eth.Hex(address(p.Target)), eth.Hex(address(p.Relayer))
	hash := eth.Keccak256(inner)
	ctx := j.Context
	flag := func(r rail.RPC, addr, method string) bool {
		var out string
		return r.Call(ctx, "eth_call", []any{map[string]string{"to": addr, "data": eth.Hex(join(sel(method), hash))}, "latest"}, &out) == nil && out == eth.Hex(word(1))
	}
	if x.Deposit != "" {
		var deposit rail.Receipt
		if l1.Canonical(ctx, x.Deposit, &deposit) != nil {
			return 0, e.Uncertain
		}
		body := join(word(0), word(p.Wei), word(p.Forced)[24:], []byte{0}, p.initData())
		index, err := event(deposit, portal, "TransactionDeposited(address,address,uint256,bytes)",
			[]string{from, eth.Hex(address(passer)), eth.Hex(word(0))}, join(word(32), dynamic(body)))
		if err != nil || index > e.Max {
			return 0, e.Uncertain
		}
		origin := eth.Keccak256(word(0), eth.Keccak256(unhex(deposit.BlockHash), word(int64(index))))
		packed := eth.RLP([]any{origin, address(p.Source)[12:], address(passer)[12:], big.NewInt(0), big.NewInt(p.Wei), big.NewInt(p.Forced), big.NewInt(0), p.initData()})
		if eth.Hex(eth.Keccak256([]byte{0x7e}, packed)) != x.Base {
			return 0, e.Uncertain
		}
	}
	var base, proof, end rail.Receipt
	if l2.Canonical(ctx, x.Base, &base) != nil {
		return 0, e.Uncertain
	}
	_, err := event(base, passer, "MessagePassed(uint256,address,address,uint256,uint256,bytes,bytes32)",
		[]string{x.Nonce, from, to}, join(word(p.Wei), word(p.Forward), word(128), hash, word(0)))
	if err != nil || !flag(l2, passer, "sentMessages(bytes32)") {
		return 0, e.Uncertain
	}
	if x.Stage == "prove" {
		return rail.Number(base.BlockNumber)
	}
	if l1.Canonical(ctx, x.Proved, &proof) != nil {
		return 0, e.Uncertain
	}
	_, err = event(proof, portal, "WithdrawalProven(bytes32,address,address)", []string{eth.Hex(hash), from, to}, nil)
	_, err2 := event(proof, portal, "WithdrawalProvenExtension1(bytes32,address)", []string{eth.Hex(hash), by}, nil)
	if err != nil || err2 != nil {
		return 0, e.Uncertain
	}
	if x.Stage == "finalize" {
		return 0, nil
	}
	if l1.Canonical(ctx, x.Final, &end) != nil || !flag(l1, portal, "finalizedWithdrawals(bytes32)") {
		return 0, e.Uncertain
	}
	if _, err = event(end, portal, "WithdrawalFinalized(bytes32,bool)", []string{eth.Hex(hash)}, word(1)); err != nil {
		return 0, e.Uncertain
	}
	n, _ := rail.Number(end.BlockNumber)
	proved, _ := rail.Number(proof.BlockNumber)
	if n <= proved {
		return 0, e.Uncertain
	}
	balances := [2]*big.Int{}
	for i, block := range []uint64{n - 1, n} {
		tag := fmt.Sprintf("0x%x", block)
		var code, amount string
		if l1.Call(ctx, "eth_getCode", []any{p.Target, tag}, &code) != nil || code != "0x" ||
			l1.Call(ctx, "eth_getBalance", []any{p.Target, tag}, &amount) != nil {
			return 0, e.Uncertain
		}
		balances[i], err = eth.ParseQuantity(amount)
		if err != nil || eth.Quantity(balances[i]) != amount {
			return 0, e.Uncertain
		}
	}
	if x.Surplus.inventory(p.Wei) < 0 || new(big.Int).Sub(balances[1], balances[0]).Cmp(big.NewInt(x.Surplus.inventory(p.Wei))) != 0 {
		return 0, e.Uncertain
	}
	return n, nil
}
