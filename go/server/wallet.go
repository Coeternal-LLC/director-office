package server

// The wallet store: printed products paid for with test USDC from a buyer's wallet, sold by the
// shop beside its certificates (go/internal/office/walletprint.go, walletpay.go). Off unless
// SHOP_WALLET=testnet; see docs/wallet-store.md.
//
// Settings:
//   SHOP_WALLET=testnet           needs SHOP=testnet
//   OFFICE_URL                    this office's https address, where buyers check out
//   PRINTIFY_API_TOKEN, PRINTIFY_SHOP_ID (optional when the token sees one shop), and
//   PRINTIFY_MANUAL_APPROVAL=on   set only once a person has set the Printify shop to manual
//                                 order approval
//   SHOP_PRINT_TAX_PERCENT        default 15: set aside for tax when an order's cost is checked
//   SHOP_QUOTES_PER_MINUTE        default 10, over all buyers
//   SHOP_PAYMENTS_PER_MINUTE      default 60, over all buyers
//
//	POST /shop/orders                {"product_id": "print-...", "ship_to": {...}}
//	POST /shop/orders/{id}/payment   x402 (version 2): pay any open order with one signature
//	GET  /shop/checkout?product=     the checkout page

import (
	"bytes"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/dstack"
	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	"github.com/Coeternal-LLC/director-office/go/internal/office"
	"github.com/Coeternal-LLC/director-office/go/internal/printorder"
	"github.com/Coeternal-LLC/director-office/go/internal/shop"
	"github.com/Coeternal-LLC/director-office/go/internal/tools"
)

var (
	//go:embed checkout.html
	checkoutHTML []byte
	//go:embed checkout.js
	checkoutJS []byte
)

// newWallet builds the wallet store for a shop that is on, or says why it is off.
func newWallet(sh *office.Shop, dc *dstack.Client, env tools.Env) (*office.Wallet, string) {
	set, why := shop.ReadStoreSettings(env)
	if why != "" {
		return nil, why
	}
	if sh.DomainSeparator == nil {
		return nil, "the wallet store needs the treasury and the token's signing domain, and the shop could not set them up"
	}
	if sh.Office.Private == nil {
		return nil, "the wallet store needs the encrypted private record, for buyers' addresses"
	}
	if env("PRINTIFY_MANUAL_APPROVAL") != "on" {
		return nil, "SHOP_WALLET needs PRINTIFY_MANUAL_APPROVAL=on: a person must first set the Printify shop to manual order approval"
	}
	p, err := printorder.New(env("PRINTIFY_API_TOKEN"), env("PRINTIFY_SHOP_ID"))
	if err != nil {
		return nil, "SHOP_WALLET: " + err.Error()
	}
	seed, err := dc.GetKey(office.CheckoutDomain, "secp256k1")
	if err != nil {
		return nil, "deriving the checkout account: " + err.Error()
	}
	acct, err := eth.NewAccount(seed)
	if err != nil {
		return nil, "deriving the checkout account: " + err.Error()
	}
	return &office.Wallet{Printer: p, TaxPercent: set.TaxPercent, QuotesPerMinute: set.QuotesPerMinute,
		PaymentsPerMinute: set.PaymentsPerMinute, Checkout: acct}, ""
}

func (s *server) walletRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /shop/orders/{id}/payment", s.shopPayment)
	mux.HandleFunc("GET /shop/checkout", s.checkoutFile("text/html; charset=utf-8", checkoutHTML))
	mux.HandleFunc("GET /shop/checkout.js", s.checkoutFile("text/javascript; charset=utf-8", checkoutJS))
}

func (s *server) walletReady(w http.ResponseWriter) bool {
	if !s.shopReady(w) {
		return false
	}
	if s.shop.Wallet == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"detail": "the wallet store is off: " + s.walletOff})
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	return true
}

func (s *server) checkoutFile(typ string, body []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if !s.walletReady(w) {
			return
		}
		h := w.Header()
		h.Set("Content-Type", typ)
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; "+
			"img-src https://images-api.printify.com https://images.printify.com; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		w.Write(body)
	}
}

// placePrintOrder takes an order for a printed product; shopPlaceOrder hands it the product id and
// the decoded ship_to.
func (s *server) placePrintOrder(w http.ResponseWriter, productID string, shipTo any) {
	if !s.walletReady(w) {
		return
	}
	var to office.Recipient
	raw, _ := json.Marshal(shipTo)
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if _, ok := shipTo.(map[string]any); !ok || dec.Decode(&to) != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"detail": `ship_to must be {"name", "email", "address1", "address2", "city", "state", "zip"}, all text`})
		return
	}
	view, err := s.shop.PlacePrintOrder(productID, to)
	if err != nil {
		shopError(w, err)
		return
	}
	view["note"] = "Pay exactly the amount before expires_at: POST /shop/orders/{id}/payment (x402), or send it to pay.to. " + shop.PrintNotice
	writeJSON(w, http.StatusCreated, view)
}

func x402Header(v any) string {
	b, _ := json.Marshal(v)
	return base64.StdEncoding.EncodeToString(b)
}

// shopPayment is the x402 exchange for one order: without a signature it answers 402 with what to
// sign; with one it submits the payment (office.SettleOrder). 202 means it is on its way: ask for
// the order, or send the same signature again.
func (s *server) shopPayment(w http.ResponseWriter, r *http.Request) {
	if !s.walletReady(w) {
		return
	}
	id := r.PathValue("id")
	view, err := s.shop.Order(id, "")
	if err != nil {
		shopError(w, err)
		return
	}
	pay, _ := view["pay"].(map[string]any)
	network := fmt.Sprintf("eip155:%d", s.shop.ChainID)
	expires, _ := time.Parse(time.RFC3339, fmt.Sprint(view["expires_at"]))
	ask := func(problem string) {
		nonce := office.OrderNonce(id)
		product, _ := view["product"].(map[string]any)
		h := map[string]any{"x402Version": 2,
			"resource": map[string]any{"url": s.cfg.OfficeURL + r.URL.Path, "description": product["title"], "mimeType": "application/json"},
			"accepts": []any{map[string]any{"scheme": "exact", "network": network, "asset": pay["token"], "amount": pay["amount_base_units"],
				"payTo": pay["to"], "maxTimeoutSeconds": office.PaymentWindow,
				"extra": map[string]any{"name": s.shop.DomainName, "version": s.shop.DomainVersion}}}}
		body := map[string]any{"detail": "payment required", "expires_at": view["expires_at"], "nonce": eth.Hex(nonce[:])}
		if problem != "" {
			h["error"], body["detail"] = problem, problem
		}
		w.Header().Set("PAYMENT-REQUIRED", x402Header(h))
		writeJSON(w, http.StatusPaymentRequired, body)
	}
	closed := func() {
		writeJSON(w, http.StatusGone, map[string]any{"detail": office.ErrOrderClosed.Msg, "status": view["status"]})
	}
	sig := r.Header.Get("PAYMENT-SIGNATURE")
	if sig == "" {
		if view["result_seq"] != nil || !time.Now().Before(expires) {
			closed()
			return
		}
		ask("")
		return
	}
	auth, err := readPayment(sig, network)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": err.Error()})
		return
	}
	st, err := s.shop.SettleOrder(id, auth)
	var ue *office.UserError
	switch {
	case errors.Is(err, office.ErrOrderClosed), errors.As(err, &ue) && view["result_seq"] != nil:
		closed()
	case ue != nil:
		ask(ue.Msg)
	case err != nil:
		shopError(w, err)
	case st.State == "submitted":
		writeJSON(w, http.StatusAccepted, map[string]any{"status": "payment submitted; waiting for the chain", "tx_hash": st.TxHash})
	default:
		out := map[string]any{"success": true, "transaction": st.TxHash, "network": network, "payer": st.Payer}
		w.Header().Set("PAYMENT-RESPONSE", x402Header(out))
		writeJSON(w, http.StatusOK, out)
	}
}

// readPayment reads an x402 PAYMENT-SIGNATURE header carrying an EIP-3009 authorization.
func readPayment(header, network string) (*eth.TransferAuthorization, error) {
	var p struct {
		Version  int `json:"x402Version"`
		Accepted struct {
			Scheme  string `json:"scheme"`
			Network string `json:"network"`
		} `json:"accepted"`
		Payload struct {
			Signature     string `json:"signature"`
			Authorization struct {
				From        string `json:"from"`
				To          string `json:"to"`
				Value       string `json:"value"`
				ValidAfter  string `json:"validAfter"`
				ValidBefore string `json:"validBefore"`
				Nonce       string `json:"nonce"`
			} `json:"authorization"`
		} `json:"payload"`
	}
	raw, err := base64.StdEncoding.DecodeString(header)
	if err != nil || json.Unmarshal(raw, &p) != nil || p.Version != 2 {
		return nil, errors.New("PAYMENT-SIGNATURE must be base64 of an x402 version 2 payment")
	}
	if p.Accepted.Scheme != "exact" || p.Accepted.Network != network {
		return nil, errors.New("only the exact scheme on " + network + " is accepted")
	}
	bad := errors.New("the payment's authorization is malformed")
	number := func(v string) *big.Int { // a token amount or a time: at most 256 bits
		n, ok := new(big.Int).SetString(v, 10)
		if !ok || n.Sign() < 0 || n.BitLen() > 256 {
			return nil
		}
		return n
	}
	a := p.Payload.Authorization
	out := &eth.TransferAuthorization{Value: number(a.Value), ValidAfter: number(a.ValidAfter), ValidBefore: number(a.ValidBefore)}
	var err1, err2 error
	out.From, err1 = eth.ParseAddress(a.From)
	out.To, err2 = eth.ParseAddress(a.To)
	nonce, err3 := hex.DecodeString(strings.TrimPrefix(a.Nonce, "0x"))
	sig, err4 := hex.DecodeString(strings.TrimPrefix(p.Payload.Signature, "0x"))
	if err := errors.Join(err1, err2, err3, err4); err != nil || len(nonce) != 32 || len(sig) != 65 ||
		out.Value == nil || out.ValidAfter == nil || out.ValidBefore == nil {
		return nil, bad
	}
	copy(out.Nonce[:], nonce)
	copy(out.R[:], sig[:32])
	copy(out.S[:], sig[32:64])
	if out.V = sig[64]; out.V < 2 {
		out.V += 27
	}
	if out.V != 27 && out.V != 28 {
		return nil, bad
	}
	return out, nil
}

// walletInfo is the wallet store in /identity while it or the whole shop is off. Orders that need a person stay
// listed, and paid ones that nobody prints meanwhile are added.
func (s *server) walletInfo() map[string]any {
	d := map[string]any{"enabled": false, "why": s.walletOff}
	if s.shop == nil {
		d["why"] = "the shop is off"
	}
	if need := office.NeedsAttention(s.office.Store.All(), false); len(need) > 0 {
		d["needs_attention"] = need
	}
	return d
}
