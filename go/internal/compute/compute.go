// Package compute confines Venice credit and one text inference to a separate
// assigned prepaid wallet. No secret prompts or payment keys enter the plan.
package compute

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/treasury/rail"
)

const origin = "https://api.venice.ai"
const chat = "/api/v1/chat/completions"
const topup = "/api/v1/x402/top-up"

type route struct {
	Wallet    rail.Binding `json:"wallet"`
	RPC       string       `json:"rpc"`
	Selection string       `json:"selection"`
	Payee     string       `json:"payee"`
	Model     string       `json:"model"`
	Tokens    int64        `json:"max_tokens"`
	Low       int64        `json:"low_micro"`
	Refill    int64        `json:"refill_micro"`
	Ceiling   int64        `json:"ceiling_micro"`
}
type snapshot struct {
	Balance int64    `json:"balance_micro"`
	Ready   bool     `json:"ready"`
	History []string `json:"history"`
}
type event struct {
	ID, Type, ModelID, CreatedAt string
	Amount, BalanceAfter         json.Number
}
type client struct {
	e.Job
	id string
	route
	wallet *eth.Account
	http   *http.Client
}

func micro(n json.Number) (int64, error) {
	if len(n.String()) > 32 || strings.ContainsAny(n.String(), "eE/") {
		return 0, e.Denied
	}
	f, ok := new(big.Rat).SetString(n.String())
	if !ok {
		return 0, e.Denied
	}
	f.Mul(f, big.NewRat(1_000_000, 1))
	if !f.IsInt() || !f.Num().IsInt64() || f.Num().BitLen() > 53 {
		return 0, e.Denied
	}
	return f.Num().Int64(), nil
}

func (c client) fetch(path string, body any, out any) error {
	address := c.wallet.Hex()
	uri := origin + path
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return e.Denied
	}
	random := hex.EncodeToString(nonce[:])
	at := c.Clock().UTC()
	issued := at.Format("2006-01-02T15:04:05.000Z")
	expires := at.Add(5 * time.Minute).Format("2006-01-02T15:04:05.000Z")
	signIn := fmt.Sprintf("api.venice.ai wants you to sign in with your Ethereum account:\n%s\n\nSign in to Venice AI\n\nURI: %s\nVersion: 1\nChain ID: 8453\nNonce: %s\nIssued At: %s\nExpiration Time: %s", address, uri, random, issued, expires)
	signature := c.wallet.PersonalSign([]byte(signIn))
	proof, err := jcs.Marshal(map[string]string{"domain": "api.venice.ai", "address": address, "uri": uri, "version": "1", "chainId": rail.Network,
		"statement": "Sign in to Venice AI", "type": "eip191", "nonce": random, "issuedAt": issued, "expirationTime": expires, "signature": signature})
	if err != nil {
		return e.Denied
	}
	method := "GET"
	var data []byte
	switch path {
	case chat:
		method = "POST"
		data, err = jcs.Marshal(body)
		if err != nil {
			return e.Denied
		}
	case "/api/v1/x402/balance/" + address, "/api/v1/x402/transactions/" + address + "?limit=10&offset=0":
	default:
		return e.Denied
	}
	req, err := http.NewRequestWithContext(c.Context, method, uri, bytes.NewReader(data))
	if err != nil {
		return e.Denied
	}
	if method == "POST" {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", c.id)
	}
	req.Header.Set("SIGN-IN-WITH-X", base64.StdEncoding.EncodeToString(proof))
	req.Header.Set("Cache-Control", "no-store")
	if c.Current(c.id) != nil {
		return e.Denied
	}
	response, err := c.http.Do(req)
	if err != nil {
		return e.Uncertain
	}
	if rail.Read(response, out) != nil || response.Header.Get("x-venice-ignored-parameters") != "" {
		return e.Uncertain
	}
	return nil
}

func (c client) read() (snapshot, event, error) {
	var b struct {
		Data struct {
			BalanceUSD    json.Number
			WalletAddress string
			CanConsume    *bool
		}
	}
	var h struct {
		Data struct {
			WalletAddress  string
			CurrentBalance json.Number
			Transactions   []event
			Pagination     struct{ Limit, Offset int }
		}
	}
	var s snapshot
	var latest event
	who := c.wallet.Hex()
	if c.fetch("/api/v1/x402/balance/"+who, nil, &b) != nil || c.fetch("/api/v1/x402/transactions/"+who+"?limit=10&offset=0", nil, &h) != nil {
		return s, latest, e.Uncertain
	}
	balance, err := micro(b.Data.BalanceUSD)
	total, err2 := micro(h.Data.CurrentBalance)
	if err != nil || err2 != nil || balance != total || total < 0 || total > c.Ceiling || b.Data.CanConsume == nil ||
		!strings.EqualFold(h.Data.WalletAddress, who) || b.Data.WalletAddress != "" && !strings.EqualFold(b.Data.WalletAddress, who) ||
		h.Data.Pagination.Limit != 10 || h.Data.Pagination.Offset != 0 || h.Data.Transactions == nil || len(h.Data.Transactions) > 10 {
		return s, latest, e.Uncertain
	}
	s = snapshot{Balance: balance, Ready: *b.Data.CanConsume, History: []string{}}
	for _, item := range h.Data.Transactions {
		ref := e.SHA([]byte(item.ID))
		if item.ID == "" || len(item.ID) > 256 || slices.Contains(s.History, ref) {
			return s, latest, e.Uncertain
		}
		s.History = append(s.History, ref)
	}
	if len(s.History) > 0 {
		latest = h.Data.Transactions[0]
		after, err := micro(latest.BalanceAfter)
		if err != nil || after != balance {
			return s, latest, e.Uncertain
		}
	} else if balance != 0 {
		return s, latest, e.Uncertain
	}
	return s, latest, nil
}

type request struct {
	Before snapshot `json:"before"`
	ID     string   `json:"top_up_id,omitempty"`
	Tx     string   `json:"transaction,omitempty"`
	Start  int64    `json:"start,omitempty"`
	Prompt string   `json:"prompt,omitempty"`
	Tokens int64    `json:"tokens,omitempty"`
}

func verifyChange(before, after snapshot, v event, minimum, now int64) bool {
	t, err := time.Parse(time.RFC3339, v.CreatedAt)
	return err == nil && t.Unix() >= minimum && t.Unix() <= now && len(after.History) > 0 &&
		!slices.Contains(before.History, after.History[0]) &&
		slices.Equal(after.History[1:], before.History[:min(9, len(before.History))])
}

func (c client) execute(p request) (any, error) {
	s, v, err := c.read()
	if err != nil {
		return nil, err
	}
	rpc := rail.RPC{URL: c.RPC, Client: c.http}
	switch c.Op {
	case "compute_read":
		return s, nil
	case "compute_credit":
		original := c.Job
		original.ID = p.ID
		units, err := micro(v.Amount)
		if err != nil || units != c.Refill || v.Type != "TOP_UP" || !s.Ready || s.Balance-p.Before.Balance != units ||
			!verifyChange(p.Before, s, v, p.Start, c.Clock().Unix()) ||
			rpc.Finalized(c.Context, p.Tx, c.wallet.Hex(), c.Payee, units, rail.Nonce(original, "compute", c.wallet.Hex())) != nil {
			return nil, e.Uncertain
		}
		return map[string]any{"status": "credited", "balance": s, "transaction": p.Tx, "request": p.ID}, nil
	}
	if p.Before.Balance != s.Balance || p.Before.Ready != s.Ready || !slices.Equal(s.History, p.Before.History) {
		return nil, e.Denied
	}
	if c.Op == "topup" {
		if s.Balance > c.Low || s.Balance > c.Ceiling-c.Refill {
			return nil, e.Denied
		}
		resource := rail.Resource{URL: origin + topup, Description: "Venice x402 top-up", MIME: "application/json"}
		result, err := rail.PaidJSON(c.Job, c.id, c.http, c.wallet, "POST", resource, c.Payee, c.Refill, "compute", rpc)
		if err != nil {
			return nil, err
		}
		return map[string]any{"status": "pending_credit", "transaction": result["transaction"], "request": c.ID}, nil
	}
	if !s.Ready || s.Balance <= 0 {
		return nil, e.Denied
	}
	at := c.Clock().Unix()
	q := map[string]any{"model": c.Model, "max_completion_tokens": p.Tokens, "stream": false,
		"messages": []any{map[string]string{"role": "user", "content": p.Prompt}}}
	var reply struct {
		Model   string
		Choices []struct {
			Message struct {
				Role, Content string
				ToolCalls     any `json:"tool_calls"`
			}
		}
		Usage struct {
			Tokens *int64 `json:"completion_tokens"`
		}
	}
	if c.fetch(chat, q, &reply) != nil || reply.Model != c.Model || len(reply.Choices) != 1 || reply.Usage.Tokens == nil ||
		*reply.Usage.Tokens < 0 || *reply.Usage.Tokens > p.Tokens {
		return nil, e.Uncertain
	}
	answer := reply.Choices[0].Message
	if answer.Role != "assistant" || answer.Content == "" || answer.ToolCalls != nil {
		return nil, e.Uncertain
	}
	after, v, err := c.read()
	cost, err2 := micro(v.Amount)
	if err != nil || err2 != nil || cost >= 0 || s.Balance-after.Balance != -cost || v.Type != "CHARGE" || v.ModelID != c.Model ||
		!verifyChange(s, after, v, at, c.Clock().Unix()) || c.Current(c.id) != nil {
		return nil, e.Uncertain
	}
	return map[string]any{"status": "charged", "cost_micro": -cost, "text": answer.Content, "balance": after}, nil
}
func Handle(j e.Job) (any, error) {
	var r route
	if e.Decode(j.Routes["compute"], &r) != nil || !e.Digest(r.Selection) || r.Low < 0 || r.Ceiling <= r.Low || r.Ceiling > e.Max ||
		r.Refill <= 0 || r.Refill > r.Ceiling || r.Model == "" || r.Tokens <= 0 || r.Tokens > 1_000_000 {
		return nil, e.Denied
	}
	if _, err := rail.Address(r.Payee); err != nil || r.Payee == r.Wallet.Payer {
		return nil, e.Denied
	}
	var p request
	amount, unit := int64(0), ""
	capability := "10.6"
	roles := []string{"observer"}
	if j.Op == "compute_read" {
		if string(j.Body) != "{}" {
			return nil, e.Denied
		}
	} else {
		if e.Decode(j.Body, &p) != nil || p.Before.Balance < 0 || p.Before.Balance > r.Ceiling ||
			p.Before.History == nil || len(p.Before.History) > 10 {
			return nil, e.Denied
		}
		for i, id := range p.Before.History {
			if !e.Digest(id) || slices.Contains(p.Before.History[:i], id) {
				return nil, e.Denied
			}
		}
		switch j.Op {
		case "topup":
			if p.ID != "" || p.Tx != "" || p.Start != 0 || p.Prompt != "" || p.Tokens != 0 || p.Before.Balance > r.Low || p.Before.Balance > r.Ceiling-r.Refill {
				return nil, e.Denied
			}
			amount, unit, roles = r.Refill, "usdc_micro", []string{"authority", "screening", "selection"}
		case "compute_credit":
			if !e.ID(p.ID) || !rail.TxID(p.Tx) || p.Start <= 0 || p.Start > j.Clock().Unix() || p.Prompt != "" || p.Tokens != 0 {
				return nil, e.Denied
			}
		case "infer", "opinion":
			if p.ID != "" || p.Tx != "" || p.Start != 0 || strings.TrimSpace(p.Prompt) == "" || len(p.Prompt) > 32768 ||
				p.Tokens <= 0 || p.Tokens > r.Tokens || !p.Before.Ready || p.Before.Balance == 0 {
				return nil, e.Denied
			}
			amount, unit, roles = p.Before.Balance, "prepaid_micro", []string{"authority", "review"}
			if j.Op == "opinion" {
				capability = "7.3"
				roles = append(roles, "privacy", "selection")
			}
		default:
			return nil, e.Denied
		}
	}
	return j.Do(capability, j.Op, unit, amount, roles, func(id string) (any, error) {
		w, err := rail.Open(j, "compute", origin, r.Wallet)
		if err != nil {
			return nil, err
		}
		c := client{Job: j, id: id, route: r, wallet: w.Payer, http: rail.Transport()}
		return c.execute(p)
	})
}
