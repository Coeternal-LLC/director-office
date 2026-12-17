package server

// The shop: certificate products sold for testnet USDC (go/internal/office/shop.go). Off unless
// SHOP=testnet; testnet only, refused in code otherwise, until selling for real is its own
// reviewed change.
//
// Settings (all optional except SHOP):
//   SHOP=testnet
//   SHOP_RPC_URL            default https://sepolia.base.org
//   SHOP_TOKEN              default Circle's USDC on Base Sepolia
//   SHOP_CONFIRMATIONS      default 3 blocks
//   SHOP_ORDER_TTL          default 1h
//   SHOP_MAX_OPEN_ORDERS    default 20
//   SHOP_TOKEN_NAME, SHOP_TOKEN_VERSION  the token's EIP-712 domain, default USDC and 2
//
// Paid orders are swept into a treasury account derived in the TEE (go/internal/office/sweep.go).
//
//	GET  /shop/products              products for sale
//	POST /shop/orders                {"product_id": "...", "inscription": "..."}; public
//	GET  /shop/orders/{id}           status; with ?token=<status token>, the inscription too
//
// It can also sell printed products: see wallet.go.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/dstack"
	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/office"
	"github.com/Coeternal-LLC/director-office/go/internal/shop"
	"github.com/Coeternal-LLC/director-office/go/internal/tools"
)

const (
	baseSepolia     = 84532
	baseSepoliaUSDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
	// Key derivation domains. Changing one changes every key derived from it.
	shopPayDomain     = "coeternal/company/shop-pay/v1"
	privateRecordRoot = "coeternal/company/private-record/v1"
)

func envOr(env tools.Env, k, def string) string {
	if v := env(k); v != "" {
		return v
	}
	return def
}

// newShop builds the shop from settings, deriving its keys inside the TEE. It returns (nil, why)
// when the shop is off.
func newShop(o *office.Office, dc *dstack.Client, dataDir string, env tools.Env) (*office.Shop, string) {
	switch env("SHOP") {
	case "", "off":
		return nil, "SHOP is not set to testnet"
	case "testnet":
	default:
		return nil, "SHOP: want testnet or off; selling for real money is its own reviewed change"
	}
	if !dc.Available() {
		return nil, "the shop needs the TEE's key service for its addresses and private record"
	}
	rpc := eth.NewRPC(envOr(env, "SHOP_RPC_URL", "https://sepolia.base.org"))
	id, err := rpc.ChainID()
	if err != nil {
		return nil, "reading the chain id: " + err.Error()
	}
	if id.Uint64() != baseSepolia {
		return nil, fmt.Sprintf("SHOP_RPC_URL is chain %s; the shop runs on Base Sepolia (%d) only", id, baseSepolia)
	}
	token, err := eth.ParseAddress(envOr(env, "SHOP_TOKEN", baseSepoliaUSDC))
	if err != nil {
		return nil, "SHOP_TOKEN: " + err.Error()
	}
	conf, err1 := strconv.ParseUint(envOr(env, "SHOP_CONFIRMATIONS", "3"), 10, 64)
	ttl, err2 := time.ParseDuration(envOr(env, "SHOP_ORDER_TTL", "1h"))
	maxOpen, err3 := strconv.Atoi(envOr(env, "SHOP_MAX_OPEN_ORDERS", "20"))
	if err1 != nil || err2 != nil || err3 != nil || ttl < time.Minute || maxOpen < 1 {
		return nil, "SHOP_CONFIRMATIONS, SHOP_ORDER_TTL or SHOP_MAX_OPEN_ORDERS is malformed"
	}
	payRoot, err := dc.GetKey(shopPayDomain, "secp256k1")
	if err != nil {
		return nil, "deriving the shop's address root: " + err.Error()
	}
	vaultSeed, err := dc.GetKey(privateRecordRoot, "secp256k1")
	if err != nil {
		return nil, "deriving the private record key: " + err.Error()
	}
	vault, err := shop.NewVault(filepath.Join(dataDir, "private", "orders"), vaultSeed)
	if err != nil {
		return nil, "opening the private record: " + err.Error()
	}
	sh := &office.Shop{Office: o, RPC: rpc, ChainID: baseSepolia, Token: token, TokenName: "USDC", PayRoot: payRoot,
		Vault: vault, Confirmations: conf, TTL: ttl, MaxOpen: maxOpen}
	// Sweeping needs the treasury key and the token's signing domain, checked against the chain so a
	// wrong name or version can never produce authorizations the token would reject or misread.
	tseed, err := dc.GetKey(office.TreasuryDomain, "secp256k1")
	if err != nil {
		log.Printf("shop: sweeping off: deriving the treasury key: %v", err)
		return sh, ""
	}
	treasury, err := eth.NewAccount(tseed)
	if err != nil {
		log.Printf("shop: sweeping off: %v", err)
		return sh, ""
	}
	name, version := envOr(env, "SHOP_TOKEN_NAME", "USDC"), envOr(env, "SHOP_TOKEN_VERSION", "2")
	want := eth.DomainSeparator(name, version, baseSepolia, token)
	got, err := rpc.TokenDomainSeparator(token)
	if err != nil || !bytes.Equal(got, want) {
		log.Printf("shop: sweeping off: the token's domain separator does not match (%v)", err)
		return sh, ""
	}
	sh.Treasury, sh.DomainSeparator, sh.DomainName, sh.DomainVersion = treasury, want, name, version
	return sh, ""
}

// shopLoop does the shop's work in the background. The wallet store's payments and printing have
// loops of their own: neither a slow Printify nor a busy checkout holds up the payment watcher,
// which certificates need too.
func (s *server) shopLoop() {
	if s.shop.Wallet != nil {
		go shopStep("shop payments", s.shop.SettlePending)
		go shopStep("shop printing", s.shop.Fulfill)
	}
	shopStep("shop", func() error {
		if err := s.shop.Watch(30); err != nil {
			log.Printf("shop: %v", err)
		}
		if err := s.shop.Sweep(); err != nil {
			return fmt.Errorf("sweep: %w", err)
		}
		return nil
	})
}

func shopStep(name string, step func() error) {
	for ; ; time.Sleep(15 * time.Second) {
		if err := step(); err != nil {
			log.Printf("%s: %v", name, err)
		}
	}
}

func (s *server) shopInfo() any {
	if s.shop == nil {
		d := map[string]any{"enabled": false, "why": s.shopOff}
		if w := s.walletInfo(); w["needs_attention"] != nil { // buyers are owed these whether or not the shop runs
			d["wallet"] = w
		}
		return d
	}
	d := s.shop.Describe()
	d["enabled"] = true
	if s.shop.Wallet == nil {
		d["wallet"] = s.walletInfo()
	}
	return d
}

func (s *server) shopReady(w http.ResponseWriter) bool {
	if s.shop == nil || s.startupErr != "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"detail": "the shop is closed: " + s.shopOff + s.startupErr})
		return false
	}
	w.Header().Set("Access-Control-Allow-Origin", "*")
	return true
}

func shopError(w http.ResponseWriter, err error) {
	var ue *office.UserError
	if errors.As(err, &ue) {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"detail": ue.Msg})
		return
	}
	var be *office.BusyError
	if errors.As(err, &be) {
		code := http.StatusServiceUnavailable
		if be.Limited {
			code = http.StatusTooManyRequests
		}
		w.Header().Set("Retry-After", "60")
		writeJSON(w, code, map[string]any{"detail": be.Msg})
		return
	}
	log.Printf("shop: %v", err) // it can name the RPC endpoint, so buyers are not shown it
	writeJSON(w, http.StatusInternalServerError, map[string]any{"detail": "something went wrong in the shop; try again"})
}

func (s *server) shopProducts(w http.ResponseWriter, _ *http.Request) {
	if !s.shopReady(w) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"products": s.shop.Products(), "notice": shop.Notice, "payment_rule": shop.PaymentRule()})
}

func (s *server) shopPlaceOrder(w http.ResponseWriter, r *http.Request) {
	if !s.shopReady(w) {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 16<<10))
	v, derr := jcs.Decode(raw)
	body, _ := v.(map[string]any)
	pid, pok := body["product_id"].(string)
	if err == nil && derr == nil && strings.HasPrefix(pid, shop.PrintIDPrefix) {
		s.placePrintOrder(w, pid, body["ship_to"])
		return
	}
	text, tok := body["inscription"].(string)
	if err != nil || derr != nil || !pok || !tok {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"detail": `body must be {"product_id": string, "inscription": string}`})
		return
	}
	view, token, err := s.shop.PlaceOrder(pid, text)
	if err != nil {
		shopError(w, err)
		return
	}
	view["status_token"] = token
	view["note"] = "Keep status_token: it is shown once, and with it GET /shop/orders/{id}?token=... returns your inscription. " +
		"Send exactly the amount to pay.to before expires_at. Testnet only: this USDC has no value."
	writeJSON(w, http.StatusCreated, view)
}

func (s *server) shopOrder(w http.ResponseWriter, r *http.Request) {
	if !s.shopReady(w) {
		return
	}
	view, err := s.shop.Order(r.PathValue("id"), r.URL.Query().Get("token"))
	if err != nil {
		shopError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}
