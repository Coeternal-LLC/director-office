package office

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/Coeternal-LLC/director-office/go/internal/approval"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	"github.com/Coeternal-LLC/director-office/go/internal/leaks"
	"github.com/Coeternal-LLC/director-office/go/internal/printorder"
	priv "github.com/Coeternal-LLC/director-office/go/internal/private"
	"github.com/Coeternal-LLC/director-office/go/internal/shop"
)

// storePrinter is Printify as the wallet store sees it.
type storePrinter struct {
	mu       sync.Mutex
	quote    printorder.Cost
	quoteErr error
	quotes   int
	hang     chan struct{}    // when set, quotes and orders wait for it
	fail     map[string]error // by external id: what CreateOrder returns
	placed   []string
	addrs    []printorder.Address
	status   string
	real     printorder.Cost
}

func (p *storePrinter) Host() string { return "api.printify.com" }

func (p *storePrinter) Quote(a printorder.Address, product string, variant int64) (printorder.Cost, error) {
	p.mu.Lock()
	p.quotes++
	hang, q, err := p.hang, p.quote, p.quoteErr
	p.mu.Unlock()
	if hang != nil {
		<-hang
	}
	return q, err
}

func (p *storePrinter) CreateOrder(ext, label string, a printorder.Address, product string, variant int64) (string, error) {
	if p.hang != nil {
		<-p.hang
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(ext) > 32 || product != "prod1" || variant != 42 {
		return "", errors.New("wrong item")
	}
	if err := p.fail[ext]; err != nil {
		return "", err
	}
	p.placed, p.addrs = append(p.placed, ext), append(p.addrs, a)
	return "pf" + strings.TrimPrefix(ext, "coeternal-shop-"), nil
}

func (p *storePrinter) Order(id string) (string, printorder.Cost, error) {
	return p.status, p.real, nil
}

var buyerAda = Recipient{Name: "Ada Lovelace Buyer", Email: "ada@example.com", Address1: "12 Analytical Way",
	City: "Wilmington", State: "de", Zip: "19801"}

// walletStore is a shop on a fake chain, with one certificate product and one printed product on
// sale. The office does not sign, to keep the tests quick.
type walletStore struct {
	*Shop
	t       *testing.T
	chain   *tokenChain
	printer *storePrinter
	listing string
	clock   time.Duration // added to the real time
	reader  *age.HybridIdentity
	rpcMu   sync.Mutex
	hide    map[string]bool // RPC methods that answer null, as a node that is behind would
	drop    int             // how many broadcasts to lose
	calls   map[string]int  // RPC calls, by method
	hold    chan struct{}   // when set, eth_call waits for it
}

func newWalletStore(t *testing.T) *walletStore {
	o, _ := newOffice(t, nil)
	reader, _ := age.GenerateHybridIdentity()
	o.Private = &PrivateFiles{Dir: t.TempDir(), Recipients: []age.Recipient{reader.Recipient()}}
	w := &walletStore{t: t, reader: reader, hide: map[string]bool{}, calls: map[string]int{}, printer: &storePrinter{fail: map[string]error{}, status: "on-hold",
		quote: printorder.Cost{Item: 1200, Shipping: 500}, real: printorder.Cost{Item: 1200, Shipping: 500, Tax: 102}}}
	token := mustAddr(t, "0x036CbD53842c5426634e7929541eC2318f3dCF7e")
	w.chain = &tokenChain{head: 1000, eth: map[[20]byte]int64{}, usedNonce: map[string]bool{}, mined: map[string]string{},
		txNonce: map[[20]byte]uint64{}, token: token, domain: eth.DomainSeparator("USDC", "2", 84532, token)}
	rpc := httptest.NewServer(http.HandlerFunc(w.serve))
	t.Cleanup(rpc.Close)
	vault, err := shop.NewVault(t.TempDir(), bytes.Repeat([]byte{5}, 32))
	if err != nil {
		t.Fatal(err)
	}
	w.Shop = &Shop{Office: o, RPC: eth.NewRPC(rpc.URL), ChainID: 84532, Token: token, TokenName: "USDC", PayRoot: bytes.Repeat([]byte{3}, 32),
		Vault: vault, Confirmations: 3, TTL: time.Hour, MaxOpen: 5, Now: func() time.Time { return time.Now().Add(w.clock) },
		DomainSeparator: w.chain.domain, Wallet: &Wallet{Printer: w.printer, TaxPercent: 10, QuotesPerMinute: 100, PaymentsPerMinute: 100}}
	w.Wallet.Checkout, _ = eth.NewAccount(bytes.Repeat([]byte{8}, 32))
	w.chain.eth[w.Wallet.Checkout.Address] = 1e18

	as := w.decide(map[string]any{"kind": shop.PrintProposalKind, "title": "Tee", "price_cents": 100}, "DECISION: authorize")
	w.tool("set_shop_limit", map[string]any{"name": approval.WalletMaxCost, "cents": 2000})
	ps := w.tool("printify_create_product", map[string]any{"authorization_seq": as, "product": map[string]any{"id": "prod1",
		"title": "Tee", "variants": []any{map[string]any{"id": 42, "title": "M", "price": 100}}}})
	w.listing = fmt.Sprintf("print-%d-42", ps)
	w.tool("list_print_product", map[string]any{"listing_id": w.listing, "max_supply": 10})
	w.tool("create_certificate_product", map[string]any{"product": map[string]any{"id": "cert-1", "title": "Witness",
		"price_cents": 100, "max_supply": 5, "authorization_seq": as}})
	return w
}

// serve is the chain, with what the test hides or loses.
func (w *walletStore) serve(rw http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(b))
	var req struct {
		Method string `json:"method"`
	}
	json.Unmarshal(b, &req)
	w.rpcMu.Lock()
	hidden := w.hide[req.Method]
	lost := req.Method == "eth_sendRawTransaction" && w.drop > 0
	if lost {
		w.drop--
	}
	w.calls[req.Method]++
	hold := w.hold
	w.rpcMu.Unlock()
	if hold != nil && req.Method == "eth_call" {
		<-hold
	}
	switch {
	case lost:
		http.Error(rw, "unavailable", http.StatusBadGateway)
	case hidden:
		rw.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":null}`))
	default:
		w.chain.ServeHTTP(rw, r)
	}
}

func (w *walletStore) hiding(method string, on bool) {
	w.rpcMu.Lock()
	w.hide[method] = on
	w.rpcMu.Unlock()
}

// add writes an entry and returns its seq.
func (w *walletStore) add(e map[string]any) int {
	w.t.Helper()
	got, err := w.Office.append(e)
	if err != nil {
		w.t.Fatal(err)
	}
	seq, _ := entry.Int(got["seq"])
	return seq
}

func (w *walletStore) tool(name string, result map[string]any) int {
	w.t.Helper()
	is := w.add(map[string]any{"kind": "intent", "operation": "update", "action": managerToolPrefix + name, "role": "manager",
		"system": "test", "via": "test", "outcome": "pending"})
	return w.add(map[string]any{"kind": "result", "operation": "update", "action": managerToolPrefix + name, "role": "manager",
		"system": "test", "via": "test", "outcome": "success", "refers_to": map[string]any{"seq": is, "relation": "completes"},
		"output": map[string]any{"result": result}})
}

func (w *walletStore) decide(prop map[string]any, answer string) int {
	w.t.Helper()
	w.Office.Model.(*fakeModel).answers = []string{answer}
	_, res, err := w.Office.Decide("test", map[string]any{"question": "?", "context": map[string]any{approval.ProposalKey: prop}})
	if err != nil {
		w.t.Fatal(err)
	}
	seq, _ := entry.Int(res["seq"])
	return seq
}

// order places a printed order and returns its id and its payment address.
func (w *walletStore) order() (id, payTo string) {
	w.t.Helper()
	view, err := w.PlacePrintOrder(w.listing, buyerAda)
	if err != nil {
		w.t.Fatal(err)
	}
	return view["order_id"].(string), view["pay"].(map[string]any)["to"].(string)
}

// paid places a printed order and has it paid by a plain transfer and recorded.
func (w *walletStore) paid() string {
	w.t.Helper()
	id, to := w.order()
	w.pay(to, 1000000)
	if st := w.status(id); st != shop.SalePaid {
		w.t.Fatalf("status after payment: %q", st)
	}
	return id
}

func (w *walletStore) NeedsAttention() []any {
	return NeedsAttention(w.Office.Store.All(), w.Wallet != nil)
}

func (w *walletStore) pay(to string, amount int64) {
	w.t.Helper()
	w.chain.mu.Lock()
	head := w.chain.head
	w.chain.mu.Unlock()
	w.chain.pay(to, amount, head+1)
	w.chain.setHead(head + 5)
	if err := w.Watch(30); err != nil {
		w.t.Fatal(err)
	}
}

func (w *walletStore) status(id string) string {
	w.t.Helper()
	v, err := w.Order(id, "")
	if err != nil {
		w.t.Fatal(err)
	}
	return v["status"].(string)
}

// noLeaks fails if the buyer's details, or anything the mirror would refuse, reached the log.
func (w *walletStore) noLeaks(extra ...any) {
	w.t.Helper()
	allow := leaks.Allow{Addresses: map[string]bool{}, Emails: map[string]bool{}}
	for i, e := range w.Office.Store.All() {
		if f := leaks.Scan(fmt.Sprint("seq ", i), map[string]any(e), allow); len(f) > 0 {
			w.t.Errorf("leaks: %v", f)
		}
	}
	text := fmt.Sprint(extra...)
	for _, l := range w.Office.Store.Lines(0, w.Office.Store.Len()) {
		text += string(l)
	}
	for _, s := range []string{"Lovelace", "ada@example.com", "Analytical", "Wilmington"} {
		if strings.Contains(text, s) {
			w.t.Errorf("%q is public", s)
		}
	}
	if publicZip.MatchString(text) {
		w.t.Error("the zip code is public")
	}
}

// publicZip finds the buyer's zip code standing alone: the same five digits turn up by chance
// inside hashes and signatures.
var publicZip = regexp.MustCompile(`\b19801\b`)

func TestPrintedOrderFromPaymentToHold(t *testing.T) {
	w := newWalletStore(t)
	view, err := w.PlacePrintOrder(w.listing, buyerAda)
	if err != nil {
		t.Fatal(err)
	}
	id := view["order_id"].(string)
	in := w.Office.Store.Last()["input"].(map[string]any)
	q := in["quote"].(map[string]any)
	if q["total_cents"] != 1870.0 || q["tax_allowance_cents"] != 170.0 || q["limit_cents"] != 2000.0 {
		t.Fatalf("quote %v", q)
	}
	if err := w.Fulfill(); err != nil || len(w.printer.placed) != 0 {
		t.Fatal("printed before payment", err)
	}
	w.pay(view["pay"].(map[string]any)["to"].(string), 1000000)
	for i := 0; i < 3; i++ { // once, however often the loop runs
		if err := w.Fulfill(); err != nil {
			t.Fatal(err)
		}
	}
	if len(w.printer.placed) != 1 || w.printer.placed[0] != "coeternal-shop-"+id {
		t.Fatalf("placed %v", w.printer.placed)
	}
	if a := w.printer.addrs[0]; a.FirstName != "Ada Lovelace" || a.LastName != "Buyer" || a.Region != "DE" || a.Country != "US" {
		t.Fatalf("address %+v", a)
	}
	mine, err := w.Order(id, "")
	if err != nil || mine["status"] != shop.SaleHeld || mine["certificate"] != nil || mine["needs"] != nil {
		t.Fatalf("%v %v", mine, err)
	}
	w.noLeaks(mine, w.Describe(), w.Products())
	// The encrypted record holds the recipient, so a person can reach the buyer.
	all := w.Office.Store.All()
	intent := all[len(all)-2]
	ct, err := os.ReadFile(w.Office.Private.Path(len(all) - 2))
	if err != nil || intent["action"] != shop.PrintAction {
		t.Fatal(intent["action"], err)
	}
	file, err := priv.Open(ct, w.reader)
	if err != nil || len(priv.Check(file, intent)) > 0 || !strings.Contains(fmt.Sprint(file["openings"]), "ada@example.com") {
		t.Fatalf("%v %v", file, err)
	}
	// The unchanged sweep covers printed orders too.
	w.Treasury, _ = eth.NewAccount(bytes.Repeat([]byte{9}, 32))
	w.chain.eth[w.Treasury.Address] = 1e18
	if err := w.Sweep(); err != nil || w.chain.tokenBalance(w.Treasury.Address) != 1000000 {
		t.Fatalf("sweep: %v", err)
	}
	if c := storeOrders(w.Office.Store.All(), time.Now().Add(time.Hour), time.Minute); !c.Passed {
		t.Fatalf("audit %+v", c)
	}
}

func TestPrintOrderRefusedBeforePayment(t *testing.T) {
	w := newWalletStore(t)
	refused := func(why string) {
		t.Helper()
		n := w.Office.Store.Len()
		_, err := w.PlacePrintOrder(w.listing, buyerAda)
		var ue *UserError
		if !errors.As(err, &ue) || !strings.Contains(err.Error(), why) || w.Office.Store.Len() != n {
			t.Fatalf("want a refusal about %q with nothing logged: %v", why, err)
		}
	}
	w.printer.quote = printorder.Cost{Item: 1300, Shipping: 600} // 1900, under 2000 until tax is counted
	refused("cost more than the store allows")
	w.printer.quoteErr = printorder.ErrUnavailable
	refused("cannot make or ship")
	w.printer.quoteErr = &printorder.Error{Status: 400, Message: "12 Analytical Way is not valid"}
	refused("check it and try again")
	w.printer.quoteErr = &printorder.Error{Status: 503, Message: "down"}
	var be *BusyError
	if _, err := w.PlacePrintOrder(w.listing, buyerAda); !errors.As(err, &be) || be.Limited {
		t.Fatal(err)
	}
	w.printer.quoteErr, w.printer.quote = nil, printorder.Cost{Item: 1200, Shipping: 500}

	n := w.printer.quotes
	for field, mangle := range map[string]func(*Recipient){"name": func(r *Recipient) { r.Name = " " }, "email": func(r *Recipient) { r.Email = "ada" },
		"address1": func(r *Recipient) { r.Address1 = strings.Repeat("x", 101) }, "state": func(r *Recipient) { r.State = "Ont" },
		"zip": func(r *Recipient) { r.Zip = "K1A 0B1" }, "city": func(r *Recipient) { r.City = "a\nb" }} {
		to := buyerAda
		mangle(&to)
		if _, err := w.PlacePrintOrder(w.listing, to); err == nil || !strings.Contains(err.Error(), field) {
			t.Errorf("bad %s: %v", field, err)
		}
	}
	w.tool("unlist_print_product", map[string]any{"listing_id": w.listing})
	refused("no longer for sale")
	w.tool("list_print_product", map[string]any{"listing_id": w.listing, "max_supply": 1})
	if w.printer.quotes != n {
		t.Fatal("asked Printify about orders that could not be placed")
	}
	w.order()
	refused("sold out")

	// With no cost limit set, nothing printed is sold.
	w = newWalletStore(t)
	for _, e := range w.Office.Store.All() { // the log is append-only, so blank the only limit in memory
		if o, ok := e["output"].(map[string]any); ok {
			if r, ok := o["result"].(map[string]any); ok && r["name"] == approval.WalletMaxCost {
				r["name"] = "another_limit"
			}
		}
	}
	refused("no cost limit is set")
}

func TestStoreClosesAndReopens(t *testing.T) {
	w := newWalletStore(t)
	before := w.paid()
	w.decide(map[string]any{"kind": shop.StoreKind, "open": false, "reason": "stocktaking"}, "DECISION: authorize")
	if _, err := w.PlacePrintOrder(w.listing, buyerAda); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Fatal(err)
	}
	if err := w.Fulfill(); err != nil || w.status(before) != shop.SaleHeld {
		t.Fatal("an order placed before closing must be honored", err)
	}
	if _, _, err := w.PlaceOrder("cert-1", "certificates still sell"); err != nil {
		t.Fatal(err)
	}
	w.decide(map[string]any{"kind": shop.StoreKind, "open": true}, "DECISION: authorize, if stock is checked")
	if _, err := w.PlacePrintOrder(w.listing, buyerAda); err == nil {
		t.Fatal("a conditional answer reopened the store")
	}
	w.decide(map[string]any{"kind": shop.StoreKind, "open": true}, "DECISION: authorize")
	w.order()
}

func TestOneFailedPrintDoesNotStopTheNext(t *testing.T) {
	w := newWalletStore(t)
	a, b, c := w.paid(), w.paid(), w.paid()
	w.printer.fail[printExternalID(a)] = &printorder.Error{Status: 422, Message: "Ada Lovelace Buyer, 12 Analytical Way 19801 is not valid"}
	w.printer.fail[printExternalID(b)] = &printorder.Error{Status: 503, Message: "down"}
	err := w.Fulfill()
	if err == nil || strings.Contains(err.Error(), "Analytical") {
		t.Fatal(err)
	}
	if w.status(a) != shop.SaleNeeds || w.status(b) != shop.SaleNeeds || w.status(c) != shop.SaleHeld {
		t.Fatalf("%s, %s, %s", w.status(a), w.status(b), w.status(c))
	}
	vb, _ := w.Order(b, "")
	if !strings.Contains(vb["needs"].(string), printExternalID(b)) {
		t.Fatalf("an unknown result must say what to look up: %v", vb["needs"])
	}
	w.printer.fail = map[string]error{}
	if err := w.Fulfill(); err != nil || len(w.printer.placed) != 1 {
		t.Fatal("retried without being told to", err, w.printer.placed)
	}
	need := w.Describe()["wallet"].(map[string]any)["needs_attention"].([]any)
	check := storeOrders(w.Office.Store.All(), time.Now(), time.Hour)
	if len(need) != 2 || check.Passed || len(check.Seqs) != 2 {
		t.Fatalf("needs attention %v, audit %+v", need, check)
	}
	w.noLeaks(need, vb)

	w.tool("resolve_store_order", map[string]any{"order_id": a, "resolution": "retry"})
	w.tool("resolve_store_order", map[string]any{"order_id": b, "resolution": "refunded"})
	for i := 0; i < 2; i++ {
		if err := w.Fulfill(); err != nil {
			t.Fatal(err)
		}
	}
	if w.status(a) != shop.SaleHeld || w.status(b) != shop.SaleResolved || len(w.printer.placed) != 2 {
		t.Fatalf("%s, %s, %v", w.status(a), w.status(b), w.printer.placed)
	}
	// A retry of an order Printify already holds changes nothing.
	w.tool("resolve_store_order", map[string]any{"order_id": a, "resolution": "retry"})
	if err := w.Fulfill(); err != nil || len(w.printer.placed) != 2 {
		t.Fatal("ordered twice", err)
	}
	if c := storeOrders(w.Office.Store.All(), time.Now(), time.Hour); !c.Passed {
		t.Fatalf("audit %+v", c)
	}
}

func TestPrintInterruptedByAStop(t *testing.T) {
	w := newWalletStore(t)
	id := w.paid()
	sale := shop.Sales(w.Office.Store.All())[0]
	w.add(map[string]any{"kind": "intent", "operation": "create", "action": shop.PrintAction, "role": "service", "system": printSystem,
		"via": "x", "outcome": "pending", "input": map[string]any{"order_id": id},
		"refers_to": map[string]any{"seq": sale.PaidSeq, "relation": "follows"}})
	if err := w.Fulfill(); err != nil || len(w.printer.placed) != 0 || w.status(id) != shop.SaleNeeds {
		t.Fatal(err, w.printer.placed, w.status(id))
	}
	if l := w.Office.Store.Last(); l["outcome"] != "unknown" {
		t.Fatalf("%v", l)
	}
}

func TestPrintThatLooksWrongIsFlaggedNotRefused(t *testing.T) {
	for want, set := range map[string]func(*storePrinter){
		"above the limit":  func(p *storePrinter) { p.real = printorder.Cost{Item: 1200, Shipping: 500, Tax: 400} },
		"did not say what": func(p *storePrinter) { p.real = printorder.Cost{} },
		"not on hold":      func(p *storePrinter) { p.status = "sending-to-production" },
	} {
		w := newWalletStore(t)
		set(w.printer)
		id := w.paid()
		if err := w.Fulfill(); err != nil || len(w.printer.placed) != 1 {
			t.Fatal("a paid order must still be placed", err)
		}
		if v, _ := w.Order(id, ""); v["status"] != shop.SaleNeeds || !strings.Contains(v["needs"].(string), want) {
			t.Errorf("want %q: %v", want, v)
		}
	}
}

func TestPartPaymentNeedsAPersonWhenTheOrderExpires(t *testing.T) {
	w := newWalletStore(t)
	part, to := w.order()
	none, _ := w.order()
	w.pay(to, 400000)
	w.clock = w.TTL + shop.ExpiryGrace + time.Minute
	if err := w.Watch(30); err != nil {
		t.Fatal(err)
	}
	if v, _ := w.Order(part, ""); v["status"] != shop.SaleNeeds || !strings.Contains(v["needs"].(string), "0.40 of 1.00 USDC") {
		t.Fatalf("%v", v)
	}
	if w.status(none) != shop.SaleExpired {
		t.Fatal(w.status(none))
	}
	if err := shop.Sales(w.Office.Store.All())[0].Resolvable("retry"); err == nil {
		t.Fatal("an order not paid in full must not be printed")
	}
	w.noLeaks()
}

func TestPaymentTheScanMissedIsNotExpired(t *testing.T) {
	w := newWalletStore(t)
	id, to := w.order()
	w.hiding("eth_getLogs", true) // the node answers, but its logs are behind its balances
	w.pay(to, 1000000)
	w.clock = w.TTL + shop.ExpiryGrace + time.Minute
	if err := w.Watch(30); err != nil || w.status(id) != shop.SaleUnpaid {
		t.Fatalf("%v %s", err, w.status(id))
	}
	w.hiding("eth_getLogs", false)
	if err := w.Watch(30); err != nil || w.status(id) != shop.SalePaid {
		t.Fatalf("the payment was not found on a second look: %v %s", err, w.status(id))
	}
}

func TestSlowPrinterHoldsNobodyUpAndQuotesAreLimited(t *testing.T) {
	w := newWalletStore(t)
	w.Wallet.QuotesPerMinute = 2
	w.printer.hang = make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := w.PlacePrintOrder(w.listing, buyerAda)
		done <- err
	}()
	for asked := 0; asked == 0; time.Sleep(time.Millisecond) {
		w.printer.mu.Lock()
		asked = w.printer.quotes
		w.printer.mu.Unlock()
	}
	if _, _, err := w.PlaceOrder("cert-1", "while Printify thinks"); err != nil {
		t.Fatal(err)
	}
	close(w.printer.hang)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	w.order()
	var be *BusyError
	if _, err := w.PlacePrintOrder(w.listing, buyerAda); !errors.As(err, &be) || !be.Limited || w.printer.quotes != 2 {
		t.Fatalf("%v after %d quotes", err, w.printer.quotes)
	}
	w.clock = time.Minute
	w.order()
}

// With the wallet store on, certificates are ordered, issued and logged exactly as without it.
func TestCertificatesAreTheSameWithTheWalletStore(t *testing.T) {
	run := func(wallet bool) string {
		w := newWalletStore(t)
		if !wallet {
			w.Wallet = nil
		} else {
			for i := 0; i < w.MaxOpen; i++ {
				w.order() // a full house of printed orders leaves certificates their room
			}
		}
		n := w.Office.Store.Len()
		view, _, err := w.PlaceOrder("cert-1", "hello")
		if err != nil {
			t.Fatal(err)
		}
		w.pay(view["pay"].(map[string]any)["to"].(string), 1000000)
		if st := w.status(view["order_id"].(string)); st != "issued" {
			t.Fatal(st)
		}
		var shape []string
		var walk func(path string, v any)
		walk = func(path string, v any) {
			if m, ok := v.(map[string]any); ok {
				for k, x := range m {
					walk(path+"."+k, x)
				}
				return
			}
			shape = append(shape, path)
		}
		for i, e := range w.Office.Store.All()[n:] {
			walk(fmt.Sprint(i, " ", e["kind"], " ", e["action"]), map[string]any(e))
		}
		sort.Strings(shape)
		return strings.Join(shape, "\n")
	}
	if a, b := run(false), run(true); a != b {
		t.Fatalf("without:\n%s\n\nwith:\n%s", a, b)
	}
}

// Everything a wallet order can write is taken by the real mirror, and so passes the log's check.
func TestMirrorTakesAWholeWalletOrder(t *testing.T) {
	w := newWalletStore(t)
	w.Treasury, _ = eth.NewAccount(bytes.Repeat([]byte{9}, 32))
	w.chain.eth[w.Treasury.Address] = 1e18
	id, to := w.order()
	if _, err := w.SettleOrder(id, w.signed(w.buyer(1000000), id, to, nil)); err != nil {
		t.Fatal(err)
	}
	w.chain.setHead(1100)
	if err := errors.Join(w.SettlePending(), w.Watch(30), w.Fulfill()); err != nil || w.status(id) != shop.SaleHeld {
		t.Fatal(err, w.status(id))
	}
	bad, lost := w.paid(), w.paid()
	w.printer.fail[printExternalID(bad)] = &printorder.Error{Status: 422, Message: "12 Analytical Way"}
	w.printer.fail[printExternalID(lost)] = printorder.ErrAnswer
	if err := w.Fulfill(); err == nil || w.status(bad) != shop.SaleNeeds || w.status(lost) != shop.SaleNeeds {
		t.Fatal(err)
	}
	_, part := w.order()
	w.pay(part, 400000)
	w.clock = w.TTL + shop.ExpiryGrace + time.Minute
	if err := errors.Join(w.Watch(30), w.Sweep()); err != nil {
		t.Fatal(err)
	}
	w.tool("resolve_store_order", map[string]any{"order_id": bad, "resolution": "refunded"})
	w.decide(map[string]any{"kind": shop.StoreKind, "open": false}, "DECISION: authorize")
	mirrors(t, w.Office, false)
	w.noLeaks()
}

// within fails the test if f takes longer than anything here should that waits for nobody.
func within(t *testing.T, what string, f func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- f() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(what, err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal(what, "was held up")
	}
}

func TestSlowPrintingHoldsUpNeitherPaymentsNorCertificates(t *testing.T) {
	w := newWalletStore(t)
	w.paid()
	view, _, err := w.PlaceOrder("cert-1", "hello")
	if err != nil {
		t.Fatal(err)
	}
	w.printer.hang = make(chan struct{})
	printed := make(chan error, 1)
	go func() { printed <- w.Fulfill() }()
	within(t, "a certificate", func() error {
		w.pay(view["pay"].(map[string]any)["to"].(string), 1000000)
		return errors.Join(w.SettlePending(), w.Sweep())
	})
	if st := w.status(view["order_id"].(string)); st != "issued" {
		t.Fatal(st)
	}
	close(w.printer.hang)
	if err := <-printed; err != nil {
		t.Fatal(err)
	}
}

// A paid order is listed for a person while the wallet store is off, and printed once it is on again.
func TestPaidOrderIsListedWhileTheStoreIsOff(t *testing.T) {
	w := newWalletStore(t)
	id := w.paid()
	if need := w.NeedsAttention(); len(need) != 0 {
		t.Fatal(need)
	}
	wallet := w.Wallet
	w.Shop.Wallet = nil
	if err := w.Fulfill(); err != nil {
		t.Fatal(err)
	}
	if need := w.NeedsAttention(); len(need) != 1 || need[0].(map[string]any)["order_id"] != id {
		t.Fatal(need)
	}
	w.Shop.Wallet = wallet
	if err := w.Fulfill(); err != nil || w.status(id) != shop.SaleHeld || len(w.NeedsAttention()) != 0 {
		t.Fatal(err, w.status(id), w.NeedsAttention())
	}
}

// A paid order that was settled before it was printed is not printed when the store comes back on.
func TestSettledPaidOrderIsNotPrinted(t *testing.T) {
	w := newWalletStore(t)
	id := w.paid()
	over, to := w.order()
	w.pay(to, 1500000)
	settle := func(id string) {
		w.tool("resolve_store_order", map[string]any{"order_id": id, "resolution": "refunded"})
	}
	wallet := w.Wallet
	w.Shop.Wallet = nil
	settle(id)
	settle(over) // the overpayment
	if need := w.NeedsAttention(); w.status(id) != shop.SaleResolved || w.status(over) != shop.SalePaid || len(need) != 1 ||
		strings.Contains(fmt.Sprint(need), "0.50") {
		t.Fatal(w.status(id), w.status(over), need)
	}
	w.Shop.Wallet = wallet
	if err := w.Fulfill(); err != nil || len(w.printer.placed) != 1 || w.status(id) != shop.SaleResolved || w.status(over) != shop.SaleHeld {
		t.Fatal(err, w.printer.placed, w.status(id), w.status(over))
	}

	// Settled while Printify is being asked: one it took is flagged, and the next is not asked for.
	a, b := w.paid(), w.paid()
	w.printer.hang = make(chan struct{})
	printed := make(chan error, 1)
	n := w.Office.Store.Len()
	go func() { printed <- w.Fulfill() }()
	for w.Office.Store.Len() == n {
		time.Sleep(time.Millisecond)
	}
	settle(a)
	settle(b)
	close(w.printer.hang)
	if err := <-printed; err != nil || len(w.printer.placed) != 2 || w.status(b) != shop.SaleResolved {
		t.Fatal(err, w.printer.placed, w.status(b))
	}
	if v, _ := w.Order(a, ""); v["status"] != shop.SaleNeeds || !strings.Contains(v["needs"].(string), "could get both") {
		t.Fatalf("%v", v)
	}
	settle(a)
	if len(w.NeedsAttention()) != 0 || w.status(a) != shop.SaleResolved {
		t.Fatal(w.NeedsAttention())
	}
}

// Money sent beyond the price is owed back: the order is printed, and the rest is listed until it
// is resolved. Less than a cent is not, or anyone could make work for next to nothing.
func TestOverpaymentIsOwedBack(t *testing.T) {
	w := newWalletStore(t)
	over, to := w.order()
	w.pay(to, 900000)
	w.pay(to, 1000000)
	dusted, to := w.order()
	w.pay(to, 1)
	w.pay(to, 1000000)
	if err := w.Fulfill(); err != nil || len(w.printer.placed) != 2 {
		t.Fatal(err, w.printer.placed)
	}
	need := w.NeedsAttention()
	if len(need) != 1 || need[0].(map[string]any)["order_id"] != over || !strings.Contains(fmt.Sprint(need), "refund of 0.90 USDC") ||
		w.status(over) != shop.SaleHeld || w.status(dusted) != shop.SaleHeld {
		t.Fatalf("%v %s %s", need, w.status(over), w.status(dusted))
	}
	if c := storeOrders(w.Office.Store.All(), time.Now(), time.Hour); c.Passed || len(c.Seqs) != 1 {
		t.Fatalf("audit %+v", c)
	}
	w.tool("resolve_store_order", map[string]any{"order_id": over, "resolution": "refunded"})
	if need := w.NeedsAttention(); len(need) != 0 || w.status(over) != shop.SaleHeld {
		t.Fatal(need, w.status(over))
	}
	// Dust on an order nobody pays expires with it.
	dust, to := w.order()
	w.pay(to, 1)
	w.clock = w.TTL + shop.ExpiryGrace + time.Minute
	if err := w.Watch(30); err != nil || w.status(dust) != shop.SaleExpired || len(w.NeedsAttention()) != 0 {
		t.Fatal(err, w.status(dust), w.NeedsAttention())
	}
}

// Dust in every new block is always ahead of the scan; it must not keep an order open for ever. A
// full payment the scan has not found does.
func TestDustDoesNotKeepAnOrderOpen(t *testing.T) {
	w := newWalletStore(t)
	dusted, to := w.order()
	full, fullTo := w.order()
	w.chain.pay(fullTo, 1000000, 5000) // in no block the scan reaches
	tick := func(past time.Duration) string {
		t.Helper()
		w.chain.mu.Lock()
		w.chain.head++
		head := w.chain.head
		w.chain.mu.Unlock()
		w.chain.pay(to, 1, head)
		w.clock = w.TTL + shop.ExpiryGrace + past
		if err := w.Watch(30); err != nil {
			t.Fatal(err)
		}
		return w.status(dusted)
	}
	if st := tick(time.Minute); st != shop.SaleUnpaid {
		t.Fatal("gave up on uncounted money at once", st)
	}
	if st := tick(uncountedWait + time.Minute); st != shop.SaleExpired {
		t.Fatal(st)
	}
	if st := w.status(full); st != shop.SaleUnpaid {
		t.Fatal("gave up on a full payment", st)
	}
}

// When the node's logs never show a part payment, the order expires in the end, but the money its
// address holds is in the entry and owed back.
func TestUncountedPartPaymentIsOwedWhenTheWaitEnds(t *testing.T) {
	w := newWalletStore(t)
	none, to := w.order()
	w.pay(to, 1)
	some, someTo := w.order()
	w.pay(someTo, 300000)
	w.hiding("eth_getLogs", true)
	blind, blindTo := w.order()
	w.pay(blindTo, 400000)
	w.pay(someTo, 200000)
	w.pay(to, 1)
	w.clock = w.TTL + shop.ExpiryGrace + time.Minute
	if err := w.Watch(30); err != nil || w.status(blind) != shop.SaleUnpaid {
		t.Fatal(err, w.status(blind))
	}
	w.clock += uncountedWait
	if err := w.Watch(30); err != nil || w.status(none) != shop.SaleExpired {
		t.Fatal(err, w.status(none))
	}
	for id, want := range map[string]string{blind: "0.40 of 1.00 USDC", some: "0.50 of 1.00 USDC"} {
		if v, _ := w.Order(id, ""); v["status"] != shop.SaleNeeds || !strings.Contains(fmt.Sprint(v["needs"]), want) ||
			!strings.Contains(fmt.Sprint(v["needs"]), "found no transfer") {
			t.Errorf("want %q: %v", want, v)
		}
	}
	if c := storeOrders(w.Office.Store.All(), w.now(), time.Hour); len(w.NeedsAttention()) != 2 || c.Passed {
		t.Fatalf("%v, audit %+v", w.NeedsAttention(), c)
	}
	mirrors(t, w.Office, false)
	w.noLeaks()
}
