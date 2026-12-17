package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/Coeternal-LLC/director-office/go/internal/approval"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/office"
	"github.com/Coeternal-LLC/director-office/go/internal/printorder"
	"github.com/Coeternal-LLC/director-office/go/internal/shop"
)

// fakeChain answers the calls the shop's setup and one payment make. Every wallet holds 100 USDC,
// except those in empty; every account holds ETH. No transaction is ever mined.
func fakeChain(t *testing.T, chainID string) (*httptest.Server, map[string]bool) {
	token, _ := eth.ParseAddress(baseSepoliaUSDC)
	empty := map[string]bool{}
	sel := func(sig string) string { return eth.Hex(eth.Keccak256([]byte(sig))[:4]) }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string `json:"method"`
			Params []any  `json:"params"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		var out any
		switch req.Method {
		case "eth_chainId":
			out = chainID
		case "eth_blockNumber":
			out = "0x64"
		case "eth_call":
			data := req.Params[0].(map[string]any)["data"].(string)
			if strings.HasPrefix(data, sel("DOMAIN_SEPARATOR()")) {
				out = eth.Hex(eth.DomainSeparator("USDC", "2", baseSepolia, token))
			} else if owner := "0x" + data[len(data)-40:]; empty[owner] {
				out = "0x" + strings.Repeat("0", 64)
			} else {
				out = eth.Hex(big.NewInt(100000000).FillBytes(make([]byte, 32)))
			}
		case "eth_getBlockByNumber":
			out = map[string]any{"baseFeePerGas": "0x3e8"}
		case "eth_getBalance":
			out = "0xde0b6b3a7640000"
		case "eth_sendRawTransaction", "eth_getTransactionReceipt":
			out = nil
		default:
			out = "0x3e8"
		}
		json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": out})
	}))
	t.Cleanup(srv.Close)
	return srv, empty
}

type testPrinter struct {
	err   error
	asked chan struct{} // when set, told of an order, which then waits for hang
	hang  chan struct{}
}

func (p *testPrinter) Host() string { return "api.printify.com" }
func (p *testPrinter) Quote(printorder.Address, string, int64) (printorder.Cost, error) {
	return printorder.Cost{Item: 1000, Shipping: 500}, p.err
}
func (p *testPrinter) CreateOrder(string, string, printorder.Address, string, int64) (string, error) {
	if p.asked != nil {
		p.asked <- struct{}{}
		<-p.hang
	}
	return "o1", nil
}
func (p *testPrinter) Order(string) (string, printorder.Cost, error) {
	return "on-hold", printorder.Cost{}, nil
}

// startStore starts an office in a fake TEE with the wallet store's settings, changed by set.
func startStore(t *testing.T, chainID string, set map[string]string) (*server, string, map[string]bool) {
	chain, empty := fakeChain(t, chainID)
	env := map[string]string{"SHOP": "testnet", "SHOP_RPC_URL": chain.URL, "SHOP_WALLET": "testnet", "OFFICE_URL": "https://office.example",
		"PRINTIFY_API_TOKEN": "tok", "PRINTIFY_SHOP_ID": "123", "PRINTIFY_MANUAL_APPROVAL": "on"}
	for k, v := range set {
		env[k] = v
	}
	for k, v := range env {
		t.Setenv(k, v)
	}
	socket, _ := fakeDstack(t)
	cfg := testConfig(t, t.TempDir(), socket, fakeModel(t))
	cfg.OfficeURL = "https://office.example"
	reader, _ := age.GenerateHybridIdentity()
	cfg.RecipientsPath = filepath.Join(t.TempDir(), "recipients.txt")
	os.WriteFile(cfg.RecipientsPath, []byte("# test\n"+reader.Recipient().String()+"\n"), 0o644)
	s, srv := start(t, cfg)
	return s, srv.URL, empty
}

func TestWalletStoreIsOffUnlessSetUp(t *testing.T) {
	for name, tc := range map[string]struct {
		set       map[string]string
		chain     string
		shop      bool
		walletWhy string
	}{
		"by default":            {map[string]string{"SHOP_WALLET": ""}, "0x14a34", true, "SHOP_WALLET is not set"},
		"live":                  {map[string]string{"SHOP_WALLET": "live"}, "0x14a34", true, "own reviewed change"},
		"mainnet":               {nil, "0x2105", false, ""},
		"automatic production":  {map[string]string{"PRINTIFY_MANUAL_APPROVAL": ""}, "0x14a34", true, "PRINTIFY_MANUAL_APPROVAL"},
		"no Printify token":     {map[string]string{"PRINTIFY_API_TOKEN": ""}, "0x14a34", true, "no Printify API token"},
		"a bad office address":  {map[string]string{"OFFICE_URL": "office.example"}, "0x14a34", true, "OFFICE_URL"},
		"the wrong token names": {map[string]string{"SHOP_TOKEN_VERSION": "1"}, "0x14a34", true, "signing domain"},
	} {
		t.Run(name, func(t *testing.T) {
			s, url, _ := startStore(t, tc.chain, tc.set)
			if (s.shop != nil) != tc.shop || (s.shop != nil && s.shop.Wallet != nil) {
				t.Fatalf("shop %v (%s)", s.shop, s.shopOff)
			}
			_, id := getJSON(t, url+"/identity")
			sh := id["shop"].(map[string]any)
			if !tc.shop {
				if !strings.Contains(fmt.Sprint(sh["why"]), "Base Sepolia") {
					t.Fatalf("%v", sh)
				}
			} else if w := sh["wallet"].(map[string]any); sh["enabled"] != true || w["enabled"] != false || !strings.Contains(w["why"].(string), tc.walletWhy) {
				t.Fatalf("%v", w)
			}
			for _, p := range []string{"/shop/checkout", "/shop/checkout.js"} {
				if code, _ := getJSON(t, url+p); code != 503 {
					t.Fatalf("%s: %d", p, code)
				}
			}
		})
	}
}

// write adds an entry to the office's log, sealed as the office does it.
func write(t *testing.T, s *server, fields map[string]any) int {
	t.Helper()
	e := map[string]any{}
	for _, f := range entry.Fields {
		e[f] = nil
	}
	e["schema"], e["seq"], e["prev_entry_sha256"] = entry.Schema, s.office.Store.Len(), s.office.Store.Last()["entry_sha256"]
	e["time"], e["recorded_at"], e["service"], e["system"], e["via"] = entry.Now(), entry.Now(), s.office.Service, "test", "test"
	for k, v := range fields {
		e[k] = v
	}
	plain, err := jcs.Plain(e)
	if err != nil {
		t.Fatal(err)
	}
	pe := entry.Entry(plain.(map[string]any))
	if err := entry.Seal(pe, s.office.Signer); err != nil {
		t.Fatal(err)
	}
	if err := s.office.Store.Append(pe); err != nil {
		t.Fatal(err)
	}
	seq, _ := entry.Int(pe["seq"])
	return seq
}

// writePair writes an action's intent and its successful result, and returns the result's seq.
func writePair(t *testing.T, s *server, role, operation, action string, input, output map[string]any) int {
	t.Helper()
	is := write(t, s, map[string]any{"kind": "intent", "role": role, "operation": operation, "action": action, "outcome": "pending", "input": input})
	return write(t, s, map[string]any{"kind": "result", "role": role, "operation": operation, "action": action, "outcome": "success",
		"refers_to": map[string]any{"seq": is, "relation": "completes"}, "output": output})
}

func writeTool(t *testing.T, s *server, name string, result map[string]any) int {
	t.Helper()
	return writePair(t, s, "manager", "update", "manager tool: "+name, map[string]any{}, map[string]any{"result": result})
}

// stock puts one printed product on sale and returns its listing id.
func stock(t *testing.T, s *server) string {
	t.Helper()
	as := writePair(t, s, "director", "decide", "decision",
		map[string]any{"request": map[string]any{"context": map[string]any{approval.ProposalKey: map[string]any{
			"kind": shop.PrintProposalKind, "title": "Tee", "price_cents": 2500}}}}, map[string]any{"content": "DECISION: authorize"})
	ps := writeTool(t, s, "printify_create_product", map[string]any{"authorization_seq": as, "product": map[string]any{"id": "prod1",
		"variants": []any{map[string]any{"id": 42, "title": "M"}}}})
	writeTool(t, s, "set_shop_limit", map[string]any{"name": approval.WalletMaxCost, "cents": 2000})
	listing := fmt.Sprintf("print-%d-42", ps)
	writeTool(t, s, "list_print_product", map[string]any{"listing_id": listing, "max_supply": 5})
	return listing
}

// Printify answering slowly, or never, stops neither the payment watcher nor the sweep.
func TestShopLoopDoesNotWaitForPrintify(t *testing.T) {
	s, _, _ := startStore(t, "0x14a34", nil)
	hang := make(chan struct{})
	defer close(hang)
	printer := &testPrinter{asked: make(chan struct{}, 1), hang: hang}
	s.shop.Wallet.Printer = printer
	view, err := s.shop.PlacePrintOrder(stock(t, s), office.Recipient{Name: "Ada Buyer", Email: "ada@example.com",
		Address1: "12 Analytical Way", City: "Wilmington", State: "DE", Zip: "19801"})
	if err != nil {
		t.Fatal(err)
	}
	write(t, s, map[string]any{"kind": "result", "role": "service", "operation": "create", "action": shop.OrderAction, "outcome": "success",
		"refers_to": map[string]any{"seq": view["order_seq"], "relation": "completes"}, "output": map[string]any{"paid": true}})
	go s.shopLoop()
	<-printer.asked
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if s.shop.Describe()["treasury"].(map[string]any)["balance_usdc"] != nil { // the last thing a pass does
			return
		}
		if time.Now().After(end) {
			t.Fatal("the loop is waiting for Printify")
		}
	}
}

// When the whole shop fails to start, buyers who paid are still listed in /identity.
func TestPaidOrdersAreListedWithTheShopOff(t *testing.T) {
	s, url, _ := startStore(t, "0x14a34", nil)
	s.shop.Wallet.Printer = &testPrinter{}
	view, err := s.shop.PlacePrintOrder(stock(t, s), office.Recipient{Name: "Ada Buyer", Email: "ada@example.com",
		Address1: "12 Analytical Way", City: "Wilmington", State: "DE", Zip: "19801"})
	if err != nil {
		t.Fatal(err)
	}
	s.shop, s.shopOff = nil, "reading the chain id: timeout"
	if _, id := getJSON(t, url+"/identity"); id["shop"].(map[string]any)["wallet"] != nil {
		t.Fatalf("nobody has paid: %v", id["shop"])
	}
	write(t, s, map[string]any{"kind": "result", "role": "service", "operation": "create", "action": shop.OrderAction, "outcome": "success",
		"refers_to": map[string]any{"seq": view["order_seq"], "relation": "completes"}, "output": map[string]any{"paid": true}})
	_, id := getJSON(t, url+"/identity")
	sh := id["shop"].(map[string]any)
	w, _ := sh["wallet"].(map[string]any)
	if need, _ := w["needs_attention"].([]any); sh["enabled"] != false || len(need) != 1 ||
		need[0].(map[string]any)["order_id"] != view["order_id"] || !strings.Contains(fmt.Sprint(sh["why"]), "timeout") {
		t.Fatalf("%v", sh)
	}
}

func TestWalletStoreRoutes(t *testing.T) {
	s, url, empty := startStore(t, "0x14a34", nil)
	if s.shop == nil || s.shop.Wallet == nil {
		t.Fatalf("off: %s %s", s.shopOff, s.walletOff)
	}
	printer := &testPrinter{}
	s.shop.Wallet.Printer = printer
	if got := fmt.Sprint(s.office.Store.All()[0]["evidence"].(map[string]any)["accounts"]); !strings.Contains(got, "shop checkout") ||
		!strings.Contains(got, s.shop.Wallet.Checkout.Hex()) {
		t.Fatalf("the checkout account is not attested: %s", got)
	}
	listing := stock(t, s)

	post := func(path, body, sig string) (*http.Response, map[string]any) {
		t.Helper()
		req, _ := http.NewRequest("POST", url+path, strings.NewReader(body))
		if sig != "" {
			req.Header.Set("PAYMENT-SIGNATURE", sig)
		}
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		raw, _ := io.ReadAll(r.Body)
		if bytes.Contains(raw, []byte("Analytical")) || bytes.Contains(raw, []byte("127.0.0.1")) {
			t.Fatalf("an answer repeats the address or an internal url: %s", raw)
		}
		var out map[string]any
		json.Unmarshal(raw, &out)
		return r, out
	}
	ship := `{"name":"Ada Buyer","email":"ada@example.com","address1":"12 Analytical Way","city":"Wilmington","state":"DE","zip":"19801"}`
	body := `{"product_id":"` + listing + `","ship_to":` + ship + `}`
	for _, bad := range []string{`{"product_id":"` + listing + `"}`, `{"product_id":"` + listing + `","ship_to":"12 Analytical Way"}`,
		strings.Replace(body, `"city"`, `"country"`, 1)} {
		if r, out := post("/shop/orders", bad, ""); r.StatusCode != 422 {
			t.Fatalf("%s: %d %v", bad, r.StatusCode, out)
		}
	}
	printer.err = &printorder.Error{Status: 503, Message: "12 Analytical Way"}
	if r, _ := post("/shop/orders", body, ""); r.StatusCode != 503 || r.Header.Get("Retry-After") == "" {
		t.Fatal(r.StatusCode)
	}
	printer.err = nil
	r, order := post("/shop/orders", body, "")
	if r.StatusCode != 201 || order["status"] != shop.SaleUnpaid || order["status_token"] != nil {
		t.Fatalf("%d %v", r.StatusCode, order)
	}
	id := order["order_id"].(string)
	payTo, _ := eth.ParseAddress(order["pay"].(map[string]any)["to"].(string))
	empty["0x"+fmt.Sprintf("%x", payTo)] = true

	// x402: ask, sign what is asked for, pay.
	path := "/shop/orders/" + id + "/payment"
	r, ask := post(path, "", "")
	var required struct {
		Version  int              `json:"x402Version"`
		Resource map[string]any   `json:"resource"`
		Accepts  []map[string]any `json:"accepts"`
	}
	raw, _ := base64.StdEncoding.DecodeString(r.Header.Get("PAYMENT-REQUIRED"))
	if json.Unmarshal(raw, &required) != nil || r.StatusCode != 402 || required.Version != 2 || len(required.Accepts) != 1 {
		t.Fatalf("%d %s", r.StatusCode, raw)
	}
	terms := required.Accepts[0]
	nonce := office.OrderNonce(id)
	if terms["network"] != "eip155:84532" || terms["amount"] != "25000000" || ask["nonce"] != eth.Hex(nonce[:]) ||
		required.Resource["url"] != "https://office.example"+path {
		t.Fatalf("%v %v", terms, ask)
	}
	buyer, _ := eth.NewAccount(bytes.Repeat([]byte{6}, 32))
	pay := func(amount int64) string {
		ta := &eth.TransferAuthorization{From: buyer.Address, To: payTo, Value: big.NewInt(amount), ValidAfter: new(big.Int),
			ValidBefore: big.NewInt(time.Now().Unix() + 200), Nonce: nonce}
		if err := buyer.SignTransferAuthorization(ta, s.shop.DomainSeparator); err != nil {
			t.Fatal(err)
		}
		sig := append(append(append([]byte{}, ta.R[:]...), ta.S[:]...), ta.V)
		return x402Header(map[string]any{"x402Version": 2, "accepted": terms, "payload": map[string]any{"signature": eth.Hex(sig),
			"authorization": map[string]any{"from": buyer.Hex(), "to": eth.ChecksumAddress(payTo), "value": fmt.Sprint(amount),
				"validAfter": "0", "validBefore": ta.ValidBefore.String(), "nonce": eth.Hex(nonce[:])}}})
	}
	for _, sig := range []string{"x", x402Header(map[string]any{"x402Version": 1}), x402Header(map[string]any{"x402Version": 2})} {
		if r, _ := post(path, "", sig); r.StatusCode != 400 {
			t.Fatalf("malformed payment: %d", r.StatusCode)
		}
	}
	if r, out := post(path, "", pay(25000000)); r.StatusCode != 202 || out["tx_hash"] == nil {
		t.Fatalf("%d %v", r.StatusCode, out)
	}
	if r, out := post(path, "", pay(1)); r.StatusCode != 402 || r.Header.Get("PAYMENT-REQUIRED") == "" || !strings.Contains(fmt.Sprint(out["detail"]), "match") {
		t.Fatalf("wrong amount: %d %v", r.StatusCode, out)
	}
	for _, p := range []string{"/shop/checkout?product=" + listing, "/shop/checkout.js"} {
		r, err := http.Get(url + p)
		if err != nil || r.StatusCode != 200 || !strings.Contains(r.Header.Get("Content-Security-Policy"), "default-src 'none'") {
			t.Fatal(p, r.StatusCode, err)
		}
		r.Body.Close()
	}
	if _, id := getJSON(t, url+"/identity"); strings.Contains(fmt.Sprint(id), "Analytical") {
		t.Fatal("/identity shows an address")
	}
	if _, out := getJSON(t, url+"/shop/products"); !strings.Contains(fmt.Sprint(out["products"]), listing) {
		t.Fatalf("%v", out)
	}
	if r, _ := post("/shop/orders/0123456789abcdef/payment", "", ""); r.StatusCode != 422 {
		t.Fatal("unknown order", r.StatusCode)
	}
}

func TestReadPaymentRefusesWhatItCannotUse(t *testing.T) {
	if _, err := readPayment(strings.Repeat("A", 100), "eip155:84532"); err == nil {
		t.Fatal("not JSON")
	}
	huge := x402Header(map[string]any{"x402Version": 2, "accepted": map[string]any{"scheme": "exact", "network": "eip155:84532"},
		"payload": map[string]any{"signature": "0x" + strings.Repeat("11", 65), "authorization": map[string]any{
			"from": baseSepoliaUSDC, "to": baseSepoliaUSDC, "value": strings.Repeat("9", 90), "validAfter": "0", "validBefore": "1",
			"nonce": "0x" + strings.Repeat("11", 32)}}})
	if _, err := readPayment(huge, "eip155:84532"); err == nil {
		t.Fatal("a value over 256 bits")
	}
	if _, err := readPayment(huge, "eip155:8453"); err == nil || errors.Unwrap(err) != nil {
		t.Fatal("another chain")
	}
}
