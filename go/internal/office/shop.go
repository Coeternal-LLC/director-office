package office

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/shop"
)

// The shop sells certificate products (go/internal/shop) for USDC on a testnet, and issues each
// certificate as a signed entry in the company log.
//
//   - Order: a buyer picks a product and writes an inscription. The office derives a fresh
//     receiving address for the order inside the TEE, keeps the inscription in the private record
//     (shop.Vault), and logs an intent with the product, the address, the price and a commitment
//     to the inscription.
//   - Payment: the office watches the token's Transfer events to open orders' addresses. Once an
//     order's address has received the price, with enough confirmations, the office logs the
//     result: the certificate, naming the paying address and transaction.
//   - Expiry: an order not paid within its time is logged as a failed result.
//
// Each order address's key is HMAC(root, order id) with the root derived from the dstack key
// service, so the funds stay recoverable by this app and no person holds the keys. Nothing here
// spends from them yet.
type Shop struct {
	Office        *Office
	RPC           *eth.RPC
	ChainID       uint64
	Token         [20]byte
	TokenName     string // "USDC"
	PayRoot       []byte // TEE-derived seed for order addresses
	Vault         *shop.Vault
	Confirmations uint64
	TTL           time.Duration
	MaxOpen       int
	Now           func() time.Time
	// Treasury receives swept payments (sweep.go); nil leaves payments at the order addresses.
	Treasury *eth.Account
	// DomainSeparator is the token's EIP-712 domain, checked against the chain at startup.
	DomainSeparator []byte

	mu     sync.Mutex // one order or watch tick at a time
	cursor uint64     // next block to scan
	seen   map[string]bool
	paid   map[[20]byte]*payment

	statusMu       sync.Mutex // guards treasuryStatus, so /identity never waits on a sweep
	treasuryStatus map[string]any
}

type payment struct {
	total *big.Int
	from  string // the first payer
	txs   []any  // each transfer: tx_hash, block, amount_base_units
}

func (s *Shop) system() string { return ChainName(s.ChainID) + " " + s.TokenName }
func (s *Shop) via() string {
	if u, err := url.Parse(s.RPC.URL); err == nil && u.Host != "" {
		return u.Host
	}
	return s.RPC.URL
}

func (s *Shop) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// orderAccount is the receiving account of one order.
func (s *Shop) orderAccount(orderID string) (*eth.Account, error) {
	h := hmac.New(sha256.New, s.PayRoot)
	h.Write([]byte("coeternal/shop/order/v1/" + orderID))
	return eth.NewAccount(h.Sum(nil))
}

// order is an order as read back from its intent entry.
type order struct {
	seq        int
	id         string
	productID  string
	amount     *big.Int
	payTo      [20]byte
	fromBlock  uint64
	expiresAt  time.Time
	resultSeq  int // -1 while open
	outcome    string
	commitment string
	chain      int
	asset      string
}

func readOrders(all []entry.Entry) []*order {
	var out []*order
	byIntent := map[int]*order{}
	for _, e := range all {
		if e["action"] != shop.OrderAction || e["role"] != "service" {
			continue
		}
		seq, _ := entry.Int(e["seq"])
		switch e["kind"] {
		case "intent":
			in, _ := e["input"].(map[string]any)
			pay, _ := in["pay"].(map[string]any)
			prod, _ := in["product"].(map[string]any)
			insc, _ := in["inscription"].(map[string]any)
			o := &order{seq: seq, id: entry.Str(in["order_id"]), productID: entry.Str(prod["id"]), resultSeq: -1,
				commitment: entry.Str(insc["commitment"])}
			o.chain, _ = entry.Int(pay["chain_id"])
			o.asset = entry.Str(pay["token"])
			o.amount, _ = new(big.Int).SetString(entry.Str(pay["amount_base_units"]), 10)
			o.payTo, _ = eth.ParseAddress(entry.Str(pay["to"]))
			fb, _ := entry.Int(in["from_block"])
			o.fromBlock = uint64(fb)
			o.expiresAt, _ = time.Parse(time.RFC3339, entry.Str(in["expires_at"]))
			if o.amount == nil {
				o.amount = new(big.Int)
			}
			byIntent[seq] = o
			out = append(out, o)
		case "result":
			r, _ := e["refers_to"].(map[string]any)
			is, _ := entry.Int(r["seq"])
			if o := byIntent[is]; o != nil {
				o.resultSeq, o.outcome = seq, entry.Str(e["outcome"])
			}
		}
	}
	return out
}

// ProductView is a product as the shop lists it.
func (s *Shop) productView(p shop.Product, orders []*order) map[string]any {
	sold, open := 0, 0
	for _, o := range orders {
		if o.productID != p.ID {
			continue
		}
		switch {
		case o.resultSeq < 0:
			open++
		case o.outcome == "success":
			sold++
		}
	}
	m := p.Map()
	m["product_seq"] = p.ProductSeq
	m["price"] = shop.FormatUSDC(shop.BaseUnits(p.PriceCents)) + " " + s.TokenName
	m["chain_id"], m["token"] = s.ChainID, eth.ChecksumAddress(s.Token)
	m["sold"], m["reserved"] = sold, open
	m["available"] = p.MaxSupply - int64(sold) - int64(open)
	return m
}

// Products lists the products for sale.
func (s *Shop) Products() []any {
	all := s.Office.Store.All()
	orders := readOrders(all)
	var out []any
	for _, e := range all { // log order, so the list is stable
		if e["action"] != shop.ProductAction || e["kind"] != "result" {
			continue
		}
		seq, _ := entry.Int(e["seq"])
		delisted := shop.Delisted(all)
		for _, p := range shop.Products(all) {
			if int(p.ProductSeq) == seq {
				v := s.productView(p, orders)
				v["listed"] = !delisted[p.ID]
				if delisted[p.ID] {
					v["available"] = int64(0)
				}
				out = append(out, v)
			}
		}
	}
	return out
}

// ValidInscription reports what is wrong with an inscription, or "".
func ValidInscription(text string) string {
	if !utf8.ValidString(text) {
		return "inscription must be UTF-8 text"
	}
	n := utf8.RuneCountInString(text)
	if strings.TrimSpace(text) == "" || n > shop.MaxInscription {
		return fmt.Sprintf("inscription must be 1 to %d characters", shop.MaxInscription)
	}
	for _, r := range text {
		if unicode.IsControl(r) && r != '\n' {
			return "inscription may not contain control characters"
		}
	}
	return ""
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// PlaceOrder opens an order. It returns the order's public details and the buyer's status token,
// which is shown once and lets the buyer read the order back with its inscription.
func (s *Shop) PlaceOrder(productID, inscription string) (map[string]any, string, error) {
	if why := ValidInscription(inscription); why != "" {
		return nil, "", &UserError{why}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	all := s.Office.Store.All()
	p, ok := shop.Products(all)[productID]
	if !ok {
		return nil, "", &UserError{fmt.Sprintf("no product %q", productID)}
	}
	orders := readOrders(all)
	open := 0
	for _, o := range orders {
		if o.resultSeq < 0 {
			open++
		}
	}
	if open >= s.MaxOpen {
		return nil, "", &UserError{"too many orders are waiting for payment; try again later"}
	}
	if shop.Delisted(all)[productID] {
		return nil, "", &UserError{"this product is no longer for sale"}
	}
	if v := s.productView(p, orders); v["available"].(int64) <= 0 {
		return nil, "", &UserError{"sold out"}
	}
	id, err := randomHex(8)
	if err != nil {
		return nil, "", err
	}
	token, err := randomHex(16)
	if err != nil {
		return nil, "", err
	}
	acct, err := s.orderAccount(id)
	if err != nil {
		return nil, "", err
	}
	if err := s.testChain(); err != nil {
		return nil, "", err
	}
	head, err := s.RPC.BlockNumber()
	if err != nil {
		return nil, "", fmt.Errorf("reading the chain: %w", err)
	}
	tokenHash := sha256.Sum256([]byte(token))
	// The private record is written before the log entry, so no public entry ever points at a
	// record that does not exist.
	if err := s.Vault.Save(id, map[string]any{"order_id": id, "inscription": inscription,
		"status_token_sha256": hex.EncodeToString(tokenHash[:]), "placed_at": s.now().UTC().Format(time.RFC3339)}); err != nil {
		return nil, "", fmt.Errorf("saving the private record: %w", err)
	}
	amount := shop.BaseUnits(p.PriceCents)
	input := map[string]any{"format": shop.OrderFormat, "order_id": id,
		"product": map[string]any{"id": p.ID, "title": p.Title, "price_cents": p.PriceCents, "product_seq": p.ProductSeq,
			"authorization_seq": p.AuthorizationSeq},
		"pay": map[string]any{"chain_id": s.ChainID, "token": eth.ChecksumAddress(s.Token), "to": acct.Hex(),
			"amount_base_units": amount.String(), "amount": shop.FormatUSDC(amount) + " " + s.TokenName},
		"from_block": head, "expires_at": s.now().Add(s.TTL).UTC().Format(time.RFC3339),
		"inscription": s.Vault.Withheld(id, "inscription", inscription)}
	plain, err := jcs.Plain(input)
	if err != nil {
		return nil, "", err
	}
	ref, err := jcs.Hash(plain)
	if err != nil {
		return nil, "", err
	}
	intent, err := s.Office.append(map[string]any{"kind": "intent", "operation": "create", "action": shop.OrderAction,
		"role": "service", "system": s.system(), "via": s.via(), "outcome": "pending", "input": plain, "reference": ref})
	if err != nil {
		return nil, "", err
	}
	view := map[string]any{"order_id": id, "order_seq": intent["seq"], "status": "awaiting payment",
		"pay": input["pay"], "expires_at": input["expires_at"], "product": input["product"], "payment_rule": shop.PaymentRule()}
	return view, token, nil
}

// UserError is a refusal the buyer caused; routes answer it with 4xx.
type UserError struct{ Msg string }

func (e *UserError) Error() string { return e.Msg }

// Order returns an order's status; with the right status token it includes the inscription.
func (s *Shop) Order(id, token string) (map[string]any, error) {
	all := s.Office.Store.All()
	var o *order
	for _, x := range readOrders(all) {
		if x.id == id {
			o = x
		}
	}
	if o == nil {
		return nil, &UserError{"no such order"}
	}
	in, _ := all[o.seq]["input"].(map[string]any)
	view := map[string]any{"order_id": id, "order_seq": o.seq, "pay": in["pay"], "product": in["product"],
		"expires_at": in["expires_at"], "status": "awaiting payment", "payment_rule": shop.PaymentRule()}
	if o.resultSeq >= 0 {
		res := all[o.resultSeq]
		view["result_seq"] = o.resultSeq
		if o.outcome == "success" {
			out, _ := res["output"].(map[string]any)
			view["status"], view["certificate"] = "issued", out["certificate"]
			view["certificate_entry_sha256"] = res["entry_sha256"]
		} else {
			view["status"] = "expired"
		}
	}
	if token != "" {
		rec, err := s.Vault.Load(id)
		if err != nil {
			return nil, err
		}
		h := sha256.Sum256([]byte(token))
		want, _ := hex.DecodeString(entry.Str(rec["status_token_sha256"]))
		if subtle.ConstantTimeCompare(h[:], want) != 1 {
			return nil, &UserError{"wrong status token"}
		}
		view["inscription"] = rec["inscription"]
	}
	return view, nil
}

const logRange = 200 // blocks per eth_getLogs call; Base's public endpoint allows no more

// Watch scans for payments to open orders, issues certificates for paid ones and expires the
// rest. It is called every few seconds; one call scans at most maxChunks ranges.
func (s *Shop) Watch(maxChunks int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seen == nil {
		s.seen, s.paid = map[string]bool{}, map[[20]byte]*payment{}
	}
	var open []*order
	for _, o := range readOrders(s.Office.Store.All()) {
		if o.resultSeq < 0 {
			open = append(open, o)
		}
	}
	if len(open) == 0 {
		return nil
	}
	if err := s.testChain(); err != nil {
		return err
	}
	minFrom := open[0].fromBlock
	byAddr := map[[20]byte]*order{}
	var addrs [][20]byte
	for _, o := range open {
		if !s.bound(o) || byAddr[o.payTo] != nil {
			return fmt.Errorf("order belongs to a different shop, network or asset")
		}
		minFrom = min(minFrom, o.fromBlock)
		byAddr[o.payTo] = o
		addrs = append(addrs, o.payTo)
	}
	s.cursor = max(s.cursor, minFrom)
	head, err := s.RPC.BlockNumber()
	if err != nil {
		return err
	}
	if head < s.Confirmations {
		return nil
	}
	safe := head - s.Confirmations
	for i := 0; i < maxChunks && s.cursor <= safe; i++ {
		to := min(s.cursor+logRange-1, safe)
		logs, err := s.RPC.TransfersTo(s.Token, addrs, s.cursor, to)
		if err != nil {
			return err
		}
		for _, l := range logs {
			if l.Removed {
				continue
			}
			key, dest, blk, amt, e := s.transfer(l, s.cursor, to)
			if e != nil {
				return e
			}
			o := byAddr[dest]
			if o == nil {
				return fmt.Errorf("transfer for another address")
			}
			if s.seen[key] || blk < o.fromBlock || amt.Sign() == 0 {
				continue
			}
			s.seen[key] = true
			p := s.paid[dest]
			if p == nil {
				p = &payment{total: new(big.Int), from: addressFromTopic(l.Topics[1])}
				s.paid[dest] = p
			}
			p.total.Add(p.total, amt)
			p.txs = append(p.txs, map[string]any{"tx_hash": l.TransactionHash, "block": blk,
				"from": addressFromTopic(l.Topics[1]), "amount_base_units": amt.String()})
		}
		s.cursor = to + 1
	}
	caughtUp := s.cursor > safe
	for _, o := range open {
		if p := s.paid[o.payTo]; p != nil && p.total.Cmp(o.amount) >= 0 {
			balance, err := s.RPC.TokenBalance(s.Token, o.payTo)
			if err != nil || balance.Cmp(p.total) < 0 {
				return fmt.Errorf("payment balance and transfer history disagree")
			}
			if err := s.issue(o, p); err != nil {
				return err
			}
			continue
		}
		// The grace and the order of these checks are the buyer-facing payment rule; see
		// go/internal/shop/payment_rule.go before changing either.
		if caughtUp && s.now().After(o.expiresAt.Add(shop.ExpiryGrace)) {
			// A fresh balance can reveal a missing log or a transfer still
			// confirming. Rewind with deduplication. Never issue from balance.
			balance, err := s.RPC.TokenBalance(s.Token, o.payTo)
			if err != nil {
				return err
			}
			observed := new(big.Int)
			if p := s.paid[o.payTo]; p != nil {
				observed.Set(p.total)
			}
			if balance.Cmp(observed) > 0 && (balance.Cmp(o.amount) >= 0 || s.now().Before(o.expiresAt.Add(shop.ExpiryGrace+shop.PartialWait))) {
				s.cursor = min(s.cursor, o.fromBlock)
				continue
			}
			if balance.Cmp(observed) > 0 {
				observed.Set(balance)
			}
			if err := s.expire(o, observed); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Shop) testChain() error {
	if s.ChainID != 84532 || s.Token == ([20]byte{}) || s.Confirmations == 0 {
		return fmt.Errorf("test shop not configured")
	}
	id, err := s.RPC.ChainID()
	if err != nil || !id.IsUint64() || id.Uint64() != s.ChainID {
		return fmt.Errorf("wrong shop network")
	}
	return nil
}

func (s *Shop) bound(o *order) bool {
	key, err := s.orderAccount(o.id)
	return err == nil && key.Address == o.payTo && o.chain == int(s.ChainID) && o.asset == eth.ChecksumAddress(s.Token) && o.amount.Sign() > 0 && !o.expiresAt.IsZero()
}

func addressFromTopic(t string) string {
	if len(t) != 66 || !strings.HasPrefix(t, "0x000000000000000000000000") {
		return ""
	}
	a, err := eth.ParseAddress("0x" + t[26:])
	if err != nil {
		return ""
	}
	return eth.ChecksumAddress(a)
}

func (s *Shop) transfer(l eth.Log, from, to uint64) (key string, dest [20]byte, block uint64, amount *big.Int, err error) {
	err = fmt.Errorf("invalid transfer evidence")
	if len(l.Topics) != 3 || !strings.EqualFold(l.Topics[0], eth.TransferTopic) || !strings.EqualFold(l.Address, eth.ChecksumAddress(s.Token)) || addressFromTopic(l.Topics[1]) == "" {
		return
	}
	dest, e := eth.ParseAddress(addressFromTopic(l.Topics[2]))
	if e != nil || len(l.TransactionHash) != 66 || len(l.Data) != 66 {
		return
	}
	for _, v := range []string{l.Data, l.BlockNumber, l.TransactionHash, l.LogIndex} {
		if len(v) < 3 || len(v) > 66 || !strings.HasPrefix(v, "0x") || strings.Trim(v[2:], "0123456789abcdefABCDEF") != "" {
			return
		}
	}
	b, _ := eth.ParseQuantity(l.BlockNumber)
	i, _ := eth.ParseQuantity(l.LogIndex)
	if !b.IsUint64() || !i.IsUint64() || b.Uint64() < from || b.Uint64() > to {
		return
	}
	n, _ := eth.ParseQuantity(l.Data)
	return strings.ToLower(l.TransactionHash) + "/" + i.String(), dest, b.Uint64(), n, nil
}

// issue logs the paid order's result: the certificate.
func (s *Shop) issue(o *order, p *payment) error {
	all := s.Office.Store.All()
	prod, ok := shop.Products(all)[o.productID]
	if !ok {
		return fmt.Errorf("order %s: product %s is gone from the log", o.id, o.productID)
	}
	serial := 1
	for _, x := range readOrders(all) {
		if x.productID == o.productID && x.resultSeq >= 0 && x.outcome == "success" {
			serial++
		}
	}
	if int64(serial) > prod.MaxSupply || o.amount.Cmp(shop.BaseUnits(prod.PriceCents)) != 0 {
		return fmt.Errorf("changed certificate terms")
	}
	amount := shop.FormatUSDC(p.total) + " " + s.TokenName
	cert := map[string]any{"format": shop.CertificateFormat, "serial": serial, "of": prod.MaxSupply, "notice": shop.Notice,
		"product": map[string]any{"id": prod.ID, "title": prod.Title, "product_seq": prod.ProductSeq,
			"authorization_seq": prod.AuthorizationSeq},
		"order":  map[string]any{"id": o.id, "seq": o.seq},
		"holder": p.from,
		"payment": map[string]any{"chain_id": s.ChainID, "token": eth.ChecksumAddress(s.Token), "to": eth.ChecksumAddress(o.payTo),
			"transfers": p.txs, "amount_base_units": p.total.String(), "amount": amount},
		"inscription": map[string]any{"withheld": "private", "commitment": o.commitment}}
	if extra := new(big.Int).Sub(p.total, o.amount); extra.Cmp(shop.BaseUnits(1)) >= 0 {
		cert["payment"].(map[string]any)["review_excess_base_units"] = extra.String()
	}
	_, err := s.Office.append(map[string]any{"kind": "result", "operation": "create", "action": shop.OrderAction,
		"role": "service", "system": s.system(), "via": s.via(), "outcome": "success",
		"refers_to": map[string]any{"seq": o.seq, "relation": "completes"}, "reference": p.txs[len(p.txs)-1].(map[string]any)["tx_hash"],
		"amount": amount + " (testnet)", "output": map[string]any{"certificate": cert}})
	return err
}

func (s *Shop) expire(o *order, observed *big.Int) error {
	out := map[string]any{"expired": true, "detail": "not paid before " + o.expiresAt.UTC().Format(time.RFC3339)}
	if observed.Cmp(shop.BaseUnits(1)) >= 0 {
		out["review_partial_base_units"] = observed.String()
	}
	_, err := s.Office.append(map[string]any{"kind": "result", "operation": "create", "action": shop.OrderAction,
		"role": "service", "system": s.system(), "via": s.via(), "outcome": "failure",
		"refers_to": map[string]any{"seq": o.seq, "relation": "completes"},
		"output":    out})
	return err
}

// Describe is the shop's setup, for /identity.
func (s *Shop) Describe() map[string]any {
	return map[string]any{"chain_id": s.ChainID, "network": ChainName(s.ChainID), "token": eth.ChecksumAddress(s.Token),
		"token_name": s.TokenName, "rpc": s.via(), "confirmations": s.Confirmations, "order_ttl": s.TTL.String(),
		"max_open_orders": s.MaxOpen, "treasury": s.treasuryView()}
}

func (s *Shop) treasuryView() any {
	if s.Treasury == nil {
		return nil
	}
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	v := map[string]any{"address": s.Treasury.Hex(), "key_domain": TreasuryDomain}
	for k, x := range s.treasuryStatus {
		if x != nil {
			v[k] = x
		}
	}
	return v
}
