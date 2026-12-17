package office

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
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
	priv "github.com/Coeternal-LLC/director-office/go/internal/private"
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
// With a Wallet it also sells printed products (walletprint.go), through the same orders, addresses
// and payment watcher.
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
	DomainSeparator           []byte
	DomainName, DomainVersion string // what DomainSeparator was made from
	// Wallet sells printed products too; nil when that is off.
	Wallet *Wallet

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
	kind       string // the product's kind: shop.PrintKind, or "" for a certificate
	productID  string
	amount     *big.Int
	payTo      [20]byte
	fromBlock  uint64
	expiresAt  time.Time
	resultSeq  int // -1 while open
	outcome    string
	commitment string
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
			o := &order{seq: seq, id: entry.Str(in["order_id"]), kind: entry.Str(prod["kind"]), productID: entry.Str(prod["id"]), resultSeq: -1,
				commitment: entry.Str(insc["commitment"])}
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

// productView is a product as the shop lists it; m is what its kind says about it.
func (s *Shop) productView(p shop.Product, m map[string]any, orders []*order) map[string]any {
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
				v := s.productView(p, p.Map(), orders)
				v["listed"] = !delisted[p.ID]
				if delisted[p.ID] {
					v["available"] = int64(0)
				}
				out = append(out, v)
			}
		}
	}
	if s.Wallet != nil {
		out = append(out, s.printProducts(all, orders)...)
	}
	return out
}

// openOf counts the orders of one kind waiting for payment, so each kind has its own room.
func openOf(orders []*order, kind string) int {
	n := 0
	for _, o := range orders {
		if o.resultSeq < 0 && o.kind == kind {
			n++
		}
	}
	return n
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
	if openOf(orders, "") >= s.MaxOpen {
		return nil, "", &UserError{"too many orders are waiting for payment; try again later"}
	}
	if shop.Delisted(all)[productID] {
		return nil, "", &UserError{"this product is no longer for sale"}
	}
	if v := s.productView(p, p.Map(), orders); v["available"].(int64) <= 0 {
		return nil, "", &UserError{"sold out"}
	}
	return s.openOrder(map[string]any{"id": p.ID, "title": p.Title, "price_cents": p.PriceCents, "product_seq": p.ProductSeq,
		"authorization_seq": p.AuthorizationSeq}, p.PriceCents, map[string]any{"inscription": inscription},
		func(id string) map[string]any {
			return map[string]any{"inscription": s.Vault.Withheld(id, "inscription", inscription)}
		})
}

// openOrder gives an order its address and writes it: private, the buyer's part, to the private
// record, then the intent, with public(order id) added to it. Callers hold s.mu.
func (s *Shop) openOrder(product map[string]any, cents int64, private map[string]any,
	public func(id string) map[string]any) (map[string]any, string, error) {
	id, err := randomHex(8)
	for err == nil && !strings.ContainsAny(id, "abcdef") {
		id, err = randomHex(8) // 16 digits would read as a card number to the leak check (go/internal/leaks)
	}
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
	head, err := s.RPC.BlockNumber()
	if err != nil {
		return nil, "", fmt.Errorf("reading the chain: %w", err)
	}
	tokenHash := sha256.Sum256([]byte(token))
	// The private record is written before the log entry, so no public entry ever points at a
	// record that does not exist.
	record := map[string]any{"order_id": id, "status_token_sha256": hex.EncodeToString(tokenHash[:]),
		"placed_at": s.now().UTC().Format(time.RFC3339)}
	for k, v := range private {
		record[k] = v
	}
	if err := s.Vault.Save(id, record); err != nil {
		return nil, "", fmt.Errorf("saving the private record: %w", err)
	}
	amount := shop.BaseUnits(cents)
	input := map[string]any{"format": shop.OrderFormat, "order_id": id, "product": product,
		"pay": map[string]any{"chain_id": s.ChainID, "token": eth.ChecksumAddress(s.Token), "to": acct.Hex(),
			"amount_base_units": amount.String(), "amount": shop.FormatUSDC(amount) + " " + s.TokenName},
		"from_block": head, "expires_at": s.now().Add(s.TTL).UTC().Format(time.RFC3339)}
	for k, v := range public(id) {
		input[k] = v
	}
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
		view["result_seq"] = o.resultSeq
	}
	switch {
	case o.kind == shop.PrintKind:
		printStatus(all, id, view)
	case o.resultSeq >= 0 && o.outcome == "success":
		res := all[o.resultSeq]
		out, _ := res["output"].(map[string]any)
		view["status"], view["certificate"] = "issued", out["certificate"]
		view["certificate_entry_sha256"] = res["entry_sha256"]
	case o.resultSeq >= 0:
		view["status"] = "expired"
	}
	paymentStatus(all, id, view)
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
	minFrom := open[0].fromBlock
	byAddr := map[[20]byte]*order{}
	var addrs [][20]byte
	for _, o := range open {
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
			key := l.TransactionHash + "/" + l.LogIndex
			if l.Removed || s.seen[key] || len(l.Topics) != 3 {
				continue
			}
			s.seen[key] = true
			var dest [20]byte
			copy(dest[:], hexBytes(l.Topics[2])[12:])
			o := byAddr[dest]
			blk, _ := eth.ParseQuantity(l.BlockNumber)
			amt, _ := eth.ParseQuantity(l.Data)
			if o == nil || blk == nil || amt == nil || blk.Uint64() < o.fromBlock {
				continue
			}
			p := s.paid[dest]
			if p == nil {
				p = &payment{total: new(big.Int), from: addressFromTopic(l.Topics[1])}
				s.paid[dest] = p
			}
			p.total.Add(p.total, amt)
			p.txs = append(p.txs, map[string]any{"tx_hash": l.TransactionHash, "block": blk.Uint64(),
				"from": addressFromTopic(l.Topics[1]), "amount_base_units": amt.String()})
		}
		s.cursor = to + 1
	}
	caughtUp := s.cursor > safe
	var errs []error // one order's trouble never holds up the next
	for _, o := range open {
		p := s.paid[o.payTo]
		if p != nil && p.total.Cmp(o.amount) >= 0 {
			if o.kind == shop.PrintKind {
				errs = append(errs, s.recordPaid(o, p))
			} else {
				errs = append(errs, s.issue(o, p))
			}
			continue
		}
		// The grace and the order of these checks are the buyer-facing payment rule; see
		// go/internal/shop/payment_rule.go before changing either.
		if caughtUp && s.now().After(o.expiresAt.Add(shop.ExpiryGrace)) {
			missed, uncounted, err := s.missedPayment(o, p)
			switch {
			case err != nil:
				errs = append(errs, err)
			case missed: // look again from the order's first block before giving up on it
				s.cursor = min(s.cursor, o.fromBlock)
			default:
				errs = append(errs, s.expire(o, p, uncounted))
			}
		}
	}
	return errors.Join(errs...)
}

// uncountedWait is how long past its grace an order waits for money short of its price that the scan
// has not counted. Anyone can send a little in every new block, so it has to end.
const uncountedWait = 10 * time.Minute

// missedPayment says whether an order's address holds more than the scan has credited to it, so the
// order must not expire yet: the node's event logs can trail its balances. uncounted is how much more
// it holds. Asked for printed orders and for any order whose payment the office submitted.
func (s *Shop) missedPayment(o *order, p *payment) (missed bool, uncounted *big.Int, err error) {
	uncounted = new(big.Int)
	if o.kind != shop.PrintKind && !submitted(s.Office.Store.All(), o.id) {
		return false, uncounted, nil
	}
	bal, err := s.RPC.TokenBalance(s.Token, o.payTo)
	if err != nil {
		return false, uncounted, err
	}
	uncounted.Set(bal)
	if p != nil {
		uncounted.Sub(bal, p.total)
	}
	if uncounted.Sign() <= 0 {
		return false, uncounted, nil
	}
	return bal.Cmp(o.amount) >= 0 || s.now().Before(o.expiresAt.Add(shop.ExpiryGrace+uncountedWait)), uncounted, nil
}

func hexBytes(s string) []byte {
	b, _ := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if len(b) < 32 {
		b = append(make([]byte, 32-len(b)), b...)
	}
	return b
}

func addressFromTopic(t string) string {
	var a [20]byte
	copy(a[:], hexBytes(t)[12:])
	return eth.ChecksumAddress(a)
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
	cert := map[string]any{"format": shop.CertificateFormat, "serial": serial, "of": prod.MaxSupply, "notice": shop.Notice,
		"product": map[string]any{"id": prod.ID, "title": prod.Title, "product_seq": prod.ProductSeq,
			"authorization_seq": prod.AuthorizationSeq},
		"order":       map[string]any{"id": o.id, "seq": o.seq},
		"holder":      p.from,
		"payment":     s.paymentView(o, p),
		"inscription": map[string]any{"withheld": "private", "commitment": o.commitment}}
	return s.paidResult(o, p, map[string]any{"certificate": cert})
}

// paymentView is an order's payment as its result entry records it.
func (s *Shop) paymentView(o *order, p *payment) map[string]any {
	return map[string]any{"chain_id": s.ChainID, "token": eth.ChecksumAddress(s.Token), "to": eth.ChecksumAddress(o.payTo),
		"transfers": p.txs, "amount_base_units": p.total.String(), "amount": shop.FormatUSDC(p.total) + " " + s.TokenName}
}

// paidResult completes a paid order.
func (s *Shop) paidResult(o *order, p *payment, output map[string]any) error {
	_, err := s.Office.append(map[string]any{"kind": "result", "operation": "create", "action": shop.OrderAction,
		"role": "service", "system": s.system(), "via": s.via(), "outcome": "success",
		"refers_to": map[string]any{"seq": o.seq, "relation": "completes"}, "reference": p.txs[len(p.txs)-1].(map[string]any)["tx_hash"],
		"amount": shop.FormatUSDC(p.total) + " " + s.TokenName + " (testnet)", "output": output})
	return err
}

func (s *Shop) expire(o *order, p *payment, uncounted *big.Int) error {
	out := map[string]any{"expired": true, "detail": "not paid before " + o.expiresAt.UTC().Format(time.RFC3339)}
	var part *priv.Part
	if o.kind == shop.PrintKind && (p != nil || uncounted.Cmp(shop.OwedFrom) >= 0) {
		part = s.partPaid(o, p, uncounted, out)
	}
	_, err := s.Office.appendP(map[string]any{"kind": "result", "operation": "create", "action": shop.OrderAction,
		"role": "service", "system": s.system(), "via": s.via(), "outcome": "failure",
		"refers_to": map[string]any{"seq": o.seq, "relation": "completes"}, "output": out}, part)
	return err
}

// Describe is the shop's setup, for /identity.
func (s *Shop) Describe() map[string]any {
	d := map[string]any{"chain_id": s.ChainID, "network": ChainName(s.ChainID), "token": eth.ChecksumAddress(s.Token),
		"token_name": s.TokenName, "rpc": s.via(), "confirmations": s.Confirmations, "order_ttl": s.TTL.String(),
		"max_open_orders": s.MaxOpen, "treasury": s.treasuryView()}
	if s.Wallet != nil {
		d["wallet"] = s.walletView()
	}
	return d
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
