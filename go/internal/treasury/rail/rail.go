// Package rail holds narrow Base adapters shared by treasury and compute.
// No key, raw payment or private RPC response is returned to the journal.
package rail

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Coeternal-LLC/director-office/go/internal/dstack"
	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

const Token = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
const Network = "eip155:8453"
const Chain = 8453

var token, _ = eth.ParseAddress(Token)
var domain = eth.DomainSeparator("USD Coin", "2", Chain, token)

type Binding struct {
	Socket  string `json:"socket"`
	App     string `json:"app_id"`
	Compose string `json:"compose_hash"`
	Payer   string `json:"payer"`
	Gas     string `json:"gas,omitempty"`
}
type Wallet struct {
	Payer, Gas *eth.Account
	// This is evidence of the observed binding. An independent verifier must
	// still establish hardware custody and recognize the application.
	Quote string
}

func Address(s string) ([20]byte, error) {
	a, err := eth.ParseAddress(s)
	if err != nil || a == ([20]byte{}) || a == token || eth.ChecksumAddress(a) != s {
		return a, e.Denied
	}
	return a, nil
}

// Pinned socket paths only. Share the bounded-idle HTTP transport, never
// the identity check, derived keys or quote.
var guests sync.Map

func guest(socket string) *dstack.Client {
	if c, ok := guests.Load(socket); ok {
		return c.(*dstack.Client)
	}
	c, _ := guests.LoadOrStore(socket, dstack.New(socket))
	return c.(*dstack.Client)
}

func Open(j e.Job, purpose, origin string, b Binding) (*Wallet, error) {
	if !filepath.IsAbs(b.Socket) || b.App == "" || b.Compose == "" {
		return nil, e.Denied
	}
	company := map[string]string{"spirit": "Spirit", "creator": "Creator"}[j.Company]
	prefix := "coeternal/" + j.Project + "/" + company + "/"
	root := prefix + "base"
	role := map[string]string{"spirit": "treasury", "creator": "reserve"}[j.Company]
	name := root + "/" + role + "/v1"
	switch purpose {
	case "treasury", "settlement":
		if purpose == "settlement" {
			name = root + "/settlement/v1"
		}
		if b.Gas == "" || b.Gas == b.Payer {
			return nil, e.Denied
		}
	case "x402":
		if company != "Spirit" || b.Gas != "" || !Origin(origin) {
			return nil, e.Denied
		}
		name = prefix + "x402/client/v1/" + e.SHA([]byte(origin)) + "/payer"
	case "compute":
		if b.Gas != "" || origin != "https://api.venice.ai" {
			return nil, e.Denied
		}
		name = root + "/venice-credit/v1/payer"
	default:
		return nil, e.Denied
	}
	dc := guest(b.Socket)
	app, err := dc.Info()
	if err != nil || app["app_id"] != b.App || app["compose_hash"] != b.Compose {
		return nil, e.Denied
	}
	derive := func(domain, want string) (*eth.Account, error) {
		if _, err := Address(want); err != nil {
			return nil, e.Denied
		}
		seed, err := dc.GetKey(domain, "secp256k1")
		if err != nil {
			return nil, e.Denied
		}
		defer clear(seed)
		a, err := eth.NewAccount(seed)
		if err != nil || a.Hex() != want {
			return nil, e.Denied
		}
		return a, nil
	}
	payer, err := derive(name, b.Payer)
	if err != nil {
		return nil, e.Denied
	}
	w := &Wallet{Payer: payer}
	if b.Gas != "" {
		role := "supplier"
		if purpose == "settlement" {
			role = purpose
		}
		w.Gas, err = derive(root+"/"+role+"-gas/v1", b.Gas)
		if err != nil {
			return nil, e.Denied
		}
	}
	if j.Op != "custody" {
		return w, nil
	}
	report, err := jcs.Marshal([]string{"office-wallet/v1", j.Pin, purpose, b.Payer, b.Gas})
	if err != nil {
		return nil, e.Denied
	}
	h := sha256.Sum256(report)
	w.Quote, err = dc.Attest(h[:])
	if err != nil || w.Quote == "" {
		return nil, e.Denied
	}
	return w, nil
}

func Origin(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && raw == "https://"+u.Host && u.User == nil && !strings.Contains(u.Host, "%")
}
func Transport() *http.Client {
	return &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 65536}}
}
func Read(r *http.Response, out any) error {
	defer r.Body.Close()
	if r.StatusCode != 200 || len(r.Header.Values("Set-Cookie")) != 0 || strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]) != "application/json" {
		return e.Uncertain
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20+1))
	if err != nil || len(raw) > 1<<20 || !utf8.Valid(raw) {
		return e.Uncertain
	}
	if _, err = jcs.Decode(raw); err != nil || json.Unmarshal(raw, out) != nil {
		return e.Uncertain
	}
	return nil
}
func Nonce(j e.Job, role, payer string) [32]byte {
	// A changed price, deadline or approval never buys another use.
	return sha256.Sum256([]byte(strings.Join([]string{"office-payment/v1", role, payer, j.Company, j.Project, j.Account, j.ID}, "/")))
}
func Authorization(payer *eth.Account, payee string, units, from, until int64, nonce [32]byte) (*eth.TransferAuthorization, error) {
	to, err := Address(payee)
	if err != nil || to == payer.Address || units <= 0 || units > e.Max || from <= 0 || until <= from || until-from > 300 {
		return nil, e.Denied
	}
	a := &eth.TransferAuthorization{From: payer.Address, To: to, Value: big.NewInt(units), ValidAfter: big.NewInt(from - 1), ValidBefore: big.NewInt(until), Nonce: nonce}
	if payer.SignTransferAuthorization(a, domain) != nil {
		return nil, e.Denied
	}
	who, err := a.Signer(domain)
	if err != nil || who != payer.Address {
		return nil, e.Denied
	}
	return a, nil
}

type RPC struct {
	URL    string
	Client *http.Client
}

func (r RPC) Call(ctx context.Context, method string, params []any, dst any) error {
	u, err := url.Parse(r.URL)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" || u.Fragment != "" || u.RawQuery != "" || r.Client == nil {
		return e.Denied
	}
	raw, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		return e.Denied
	}
	req, err := http.NewRequestWithContext(ctx, "POST", r.URL, bytes.NewReader(raw))
	if err != nil {
		return e.Denied
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.Client.Do(req)
	if err != nil {
		return e.Uncertain
	}
	var answer struct {
		JSONRPC       string
		ID            int
		Error, Result json.RawMessage
	}
	if Read(resp, &answer) != nil || answer.JSONRPC != "2.0" || answer.ID != 1 || answer.Error != nil ||
		len(answer.Result) == 0 || string(answer.Result) == "null" || json.Unmarshal(answer.Result, dst) != nil {
		return e.Uncertain
	}
	return nil
}
func (r RPC) Quantity(ctx context.Context, method string, params ...any) (uint64, error) {
	if params == nil {
		params = []any{}
	}
	var s string
	if r.Call(ctx, method, params, &s) != nil {
		return 0, e.Denied
	}
	return Number(s)
}
func Number(s string) (uint64, error) {
	n, err := eth.ParseQuantity(s)
	if err != nil || !n.IsUint64() || eth.Quantity(n) != s {
		return 0, e.Denied
	}
	return n.Uint64(), nil
}
func (r RPC) contract(ctx context.Context, method string, args ...[]byte) ([]byte, error) {
	return r.contractAt(ctx, "latest", method, args...)
}
func (r RPC) contractAt(ctx context.Context, block any, method string, args ...[]byte) ([]byte, error) {
	data := eth.Keccak256([]byte(method))[:4]
	for _, a := range args {
		if len(a) > 32 {
			return nil, e.Denied
		}
		data = append(data, make([]byte, 32-len(a))...)
		data = append(data, a...)
	}
	var s string
	if r.Call(ctx, "eth_call", []any{map[string]string{"to": Token, "data": eth.Hex(data)}, block}, &s) != nil || len(s) != 66 || !strings.HasPrefix(s, "0x") {
		return nil, e.Denied
	}
	raw, err := hex.DecodeString(s[2:])
	if err != nil {
		return nil, e.Denied
	}
	return raw, nil
}
func (r RPC) VerifyAsset(ctx context.Context) error {
	chain, err := r.Quantity(ctx, "eth_chainId")
	if err != nil || chain != Chain {
		return e.Denied
	}
	dom, err := r.contract(ctx, "DOMAIN_SEPARATOR()")
	if err != nil || !bytes.Equal(dom, domain) {
		return e.Denied
	}
	decimals, err := r.contract(ctx, "decimals()")
	if err != nil || new(big.Int).SetBytes(decimals).Cmp(big.NewInt(6)) != 0 {
		return e.Denied
	}
	return nil
}
func (r RPC) Funded(ctx context.Context, a *eth.TransferAuthorization) error {
	if r.VerifyAsset(ctx) != nil {
		return e.Denied
	}
	balance, err := r.contract(ctx, "balanceOf(address)", a.From[:])
	if err != nil || new(big.Int).SetBytes(balance).Cmp(a.Value) < 0 {
		return e.Denied
	}
	used, err := r.contract(ctx, "authorizationState(address,bytes32)", a.From[:], a.Nonce[:])
	if err != nil || new(big.Int).SetBytes(used).Sign() != 0 {
		return e.Denied
	}
	return nil
}

// Inventory matches the entire covered USDC holding, including reserved claims.
func (r RPC) Inventory(ctx context.Context, owner string, expected int64) error {
	if r.VerifyAsset(ctx) != nil {
		return e.Denied
	}
	return r.inventory(ctx, owner, expected)
}

func (r RPC) inventory(ctx context.Context, owner string, expected int64) error {
	a, err := Address(owner)
	if err != nil || expected < 0 {
		return e.Denied
	}
	b, err := r.contract(ctx, "balanceOf(address)", a[:])
	if err != nil || new(big.Int).SetBytes(b).Cmp(big.NewInt(expected)) != 0 {
		return e.Denied
	}
	return nil
}
