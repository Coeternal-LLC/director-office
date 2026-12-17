package eth

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

// RPC is a JSON-RPC client for one chain. An RPC endpoint can refuse or delay a transaction but
// cannot forge one: the office checks the chain id and reads the receipt of the hash it computed.
type RPC struct {
	URL  string
	HTTP *http.Client
	id   atomic.Int64 // calls come from more than one goroutine
}

func NewRPC(url string) *RPC { return &RPC{URL: url, HTTP: &http.Client{Timeout: 30 * time.Second}} }

func (c *RPC) Call(method string, params []any, out any) error {
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": c.id.Add(1), "method": method, "params": params})
	r, err := c.HTTP.Post(c.URL, "application/json", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	defer r.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("%s: %w", method, err)
	}
	var resp struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return fmt.Errorf("%s: HTTP %d: %.200s", method, r.StatusCode, raw)
	}
	if resp.Error != nil {
		return fmt.Errorf("%s: %s (code %d)", method, resp.Error.Message, resp.Error.Code)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(resp.Result, out)
}

func parseQuantity(s string) (*big.Int, error) {
	n, ok := new(big.Int).SetString(strings.TrimPrefix(s, "0x"), 16)
	if !ok {
		if s == "0x" || s == "0x0" {
			return new(big.Int), nil
		}
		return nil, fmt.Errorf("bad quantity %q", s)
	}
	return n, nil
}

func (c *RPC) quantity(method string, params ...any) (*big.Int, error) {
	if params == nil {
		params = []any{}
	}
	var s string
	if err := c.Call(method, params, &s); err != nil {
		return nil, err
	}
	return parseQuantity(s)
}

func Hex(b []byte) string { return "0x" + hex.EncodeToString(b) }

func Quantity(n *big.Int) string { return "0x" + n.Text(16) }

func (c *RPC) ChainID() (*big.Int, error) { return c.quantity("eth_chainId") }

func (c *RPC) Balance(addr [20]byte) (*big.Int, error) {
	return c.quantity("eth_getBalance", Hex(addr[:]), "latest")
}

func (c *RPC) PendingNonce(addr [20]byte) (uint64, error) {
	n, err := c.quantity("eth_getTransactionCount", Hex(addr[:]), "pending")
	if err != nil {
		return 0, err
	}
	return n.Uint64(), nil
}

func (c *RPC) PriorityFee() (*big.Int, error) { return c.quantity("eth_maxPriorityFeePerGas") }

func (c *RPC) BaseFee() (*big.Int, error) {
	var b struct {
		BaseFee string `json:"baseFeePerGas"`
	}
	if err := c.Call("eth_getBlockByNumber", []any{"latest", false}, &b); err != nil {
		return nil, err
	}
	return parseQuantity(b.BaseFee)
}

func (c *RPC) EstimateGas(from, to [20]byte, data []byte) (uint64, error) {
	n, err := c.quantity("eth_estimateGas", map[string]any{"from": Hex(from[:]), "to": Hex(to[:]), "data": Hex(data)})
	if err != nil {
		return 0, err
	}
	return n.Uint64(), nil
}

func (c *RPC) SendRaw(raw []byte) (string, error) {
	var h string
	err := c.Call("eth_sendRawTransaction", []any{Hex(raw)}, &h)
	return h, err
}

// Receipt is the part of a transaction receipt the office records.
type Receipt struct {
	TransactionHash   string `json:"transactionHash"`
	BlockNumber       string `json:"blockNumber"`
	BlockHash         string `json:"blockHash"`
	Status            string `json:"status"`
	GasUsed           string `json:"gasUsed"`
	EffectiveGasPrice string `json:"effectiveGasPrice"`
	L1Fee             string `json:"l1Fee"` // OP Stack chains such as Base
}

// Receipt returns nil, nil while the transaction is not yet in a block.
func (c *RPC) Receipt(hash string) (*Receipt, error) {
	var r *Receipt
	if err := c.Call("eth_getTransactionReceipt", []any{hash}, &r); err != nil {
		return nil, err
	}
	return r, nil
}

// Fee is gas used times effective gas price, plus the L1 data fee where the chain reports one.
func (r *Receipt) Fee() *big.Int {
	used, _ := parseQuantity(r.GasUsed)
	price, _ := parseQuantity(r.EffectiveGasPrice)
	fee := new(big.Int)
	if used != nil && price != nil {
		fee.Mul(used, price)
	}
	if r.L1Fee != "" {
		if l1, err := parseQuantity(r.L1Fee); err == nil {
			fee.Add(fee, l1)
		}
	}
	return fee
}

// FormatEther renders wei as a decimal ETH string without rounding.
func FormatEther(wei *big.Int) string {
	if wei == nil {
		return "0"
	}
	s := wei.Text(10)
	for len(s) < 19 {
		s = "0" + s
	}
	whole, frac := s[:len(s)-18], strings.TrimRight(s[len(s)-18:], "0")
	if frac == "" {
		return whole
	}
	return whole + "." + frac
}

func (c *RPC) BlockNumber() (uint64, error) {
	n, err := c.quantity("eth_blockNumber")
	if err != nil {
		return 0, err
	}
	return n.Uint64(), nil
}

// Log is one event log, as eth_getLogs returns it.
type Log struct {
	Address         string   `json:"address"`
	Topics          []string `json:"topics"`
	Data            string   `json:"data"`
	BlockNumber     string   `json:"blockNumber"`
	TransactionHash string   `json:"transactionHash"`
	LogIndex        string   `json:"logIndex"`
	Removed         bool     `json:"removed"`
}

// TransferTopic is keccak256("Transfer(address,address,uint256)"), the ERC-20 transfer event.
var TransferTopic = Hex(Keccak256([]byte("Transfer(address,address,uint256)")))

// AddressTopic is an address as a 32-byte log topic.
func AddressTopic(a [20]byte) string { return "0x000000000000000000000000" + hex.EncodeToString(a[:]) }

// TransfersTo returns ERC-20 Transfer logs of token to any of the given addresses, in blocks
// from..to inclusive. Public endpoints cap the range (Base's at 200 blocks), so callers keep it short.
func (c *RPC) TransfersTo(token [20]byte, to [][20]byte, from, until uint64) ([]Log, error) {
	topics := make([]any, len(to))
	for i, a := range to {
		topics[i] = AddressTopic(a)
	}
	var logs []Log
	err := c.Call("eth_getLogs", []any{map[string]any{"address": Hex(token[:]),
		"fromBlock": Quantity(new(big.Int).SetUint64(from)), "toBlock": Quantity(new(big.Int).SetUint64(until)),
		"topics": []any{TransferTopic, nil, topics}}}, &logs)
	return logs, err
}

// ParseQuantity reads a 0x-prefixed hex number.
func ParseQuantity(s string) (*big.Int, error) { return parseQuantity(s) }
