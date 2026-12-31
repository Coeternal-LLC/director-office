package rail

import (
	"context"
	"fmt"
	"strings"

	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
)

type Receipt struct {
	eth.Receipt
	Logs []struct {
		eth.Log
		BlockHash string
	}
}

type blockHeader struct{ Number, Hash string }

func (r RPC) Canonical(ctx context.Context, tx string, receipt *Receipt) error {
	return r.canonicalAt(ctx, tx, receipt, &blockHeader{})
}

// One finalized cutoff can cover a batch on this RPC. Always check each
// receipt and fetch the canonical block at its individual height.
func (r RPC) canonicalAt(ctx context.Context, tx string, receipt *Receipt, head *blockHeader) error {
	if !TxID(tx) {
		return e.Denied
	}
	var block blockHeader
	blockAt := func(tag string, b any) error { return r.Call(ctx, "eth_getBlockByNumber", []any{tag, false}, b) }
	if r.Call(ctx, "eth_getTransactionReceipt", []any{tx}, receipt) != nil || receipt.TransactionHash != tx || receipt.Status != "0x1" ||
		!TxID(receipt.BlockHash) {
		return e.Uncertain
	}
	if head.Hash == "" && blockAt("finalized", head) != nil {
		return e.Uncertain
	}
	if !TxID(head.Hash) || blockAt(receipt.BlockNumber, &block) != nil || block.Number != receipt.BlockNumber || block.Hash != receipt.BlockHash {
		return e.Uncertain
	}
	h, err := Number(head.Number)
	n, err2 := Number(block.Number)
	if err != nil || err2 != nil || n == 0 || n > h || (n == h && block.Hash != head.Hash) {
		return e.Uncertain
	}
	for _, l := range receipt.Logs {
		if l.Removed || l.TransactionHash != tx || l.BlockNumber != block.Number || l.BlockHash != block.Hash {
			return e.Uncertain
		}
	}
	return nil
}

// Finalized checks the receipt against its canonical block, contemporary
// finalized head, transfer event and one-use token authorization. The approved
// RPC is an evidence source. It is not a light client or an independent auditor.
func (r RPC) Finalized(ctx context.Context, tx, payer, payee string, units int64, nonce [32]byte) error {
	return r.finalizedAt(ctx, tx, payer, payee, units, nonce, nil)
}

func (r RPC) finalizedAt(ctx context.Context, tx, payer, payee string, units int64, nonce [32]byte, head *blockHeader) error {
	from, err := Address(payer)
	if err != nil {
		return e.Denied
	}
	to, err := Address(payee)
	if err != nil || from == to || !TxID(tx) || units <= 0 {
		return e.Denied
	}
	if head == nil {
		if r.VerifyAsset(ctx) != nil {
			return e.Denied
		}
		head = &blockHeader{}
	}
	var receipt Receipt
	if r.canonicalAt(ctx, tx, &receipt, head) != nil {
		return e.Uncertain
	}
	transfers, used := 0, 0
	event := eth.Hex(eth.Keccak256([]byte("AuthorizationUsed(address,bytes32)")))
	for _, l := range receipt.Logs {
		if !strings.EqualFold(l.Address, Token) || len(l.Topics) != 3 || l.Topics[1] != eth.AddressTopic(from) {
			continue
		}
		switch l.Topics[0] {
		case eth.TransferTopic:
			if l.Topics[2] != eth.AddressTopic(to) || l.Data != fmt.Sprintf("0x%064x", units) {
				return e.Uncertain
			}
			transfers++
		case event:
			if l.Topics[2] != eth.Hex(nonce[:]) || l.Data != "0x" {
				return e.Uncertain
			}
			used++
		}
	}
	if transfers != 1 || used != 1 {
		return e.Uncertain
	}
	return nil
}

type Discharge struct {
	Transaction, Payee string
	Units              int64
	Nonce              [32]byte
}

// Settlement verifies one signed release against one pinned RPC. Neither
// the asset check nor the finalized cutoff survives the call. Inventory
// is always read afresh after the receipts. Sending revalidates funding.
func (r RPC) Settlement(ctx context.Context, payer string, expected int64, paid []Discharge, current func() error) error {
	if current == nil || current() != nil || r.VerifyAsset(ctx) != nil {
		return e.Denied
	}
	var head blockHeader
	for _, d := range paid {
		if current() != nil || r.finalizedAt(ctx, d.Transaction, payer, d.Payee, d.Units, d.Nonce, &head) != nil {
			return e.Uncertain
		}
	}
	if current() != nil || r.inventory(ctx, payer, expected) != nil || current() != nil {
		return e.Denied
	}
	return nil
}

// UnusedAfter reports evidence only. The caller must corroborate the same
// finalized block independently. Pin the state query to that exact hash.
func (r RPC) UnusedAfter(ctx context.Context, payer string, nonce [32]byte, deadline int64) (string, error) {
	owner, err := Address(payer)
	var block struct{ Hash, Number, Timestamp string }
	if err != nil || deadline <= 0 || r.VerifyAsset(ctx) != nil ||
		r.Call(ctx, "eth_getBlockByNumber", []any{"finalized", false}, &block) != nil || !TxID(block.Hash) {
		return "", e.Uncertain
	}
	n, err := Number(block.Number)
	ts, parse := Number(block.Timestamp)
	if err != nil || n == 0 || parse != nil || ts <= uint64(deadline) {
		return "", e.Uncertain
	}
	tag := map[string]any{"blockHash": block.Hash, "requireCanonical": true}
	used, err := r.contractAt(ctx, tag, "authorizationState(address,bytes32)", owner[:], nonce[:])
	if err != nil || eth.Hex(used) != "0x"+strings.Repeat("0", 64) {
		return "", e.Uncertain
	}
	return block.Hash, nil
}
