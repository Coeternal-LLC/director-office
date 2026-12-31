package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/Coeternal-LLC/director-office/go/internal/core"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/private"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
	"github.com/Coeternal-LLC/director-office/go/internal/storefront"
)

type retailLab struct {
	t                             *testing.T
	client                        *core.Client
	config                        core.Config
	shop                          *commerce
	handler                       http.Handler
	reader                        *age.HybridIdentity
	director, manager, settlement ed25519.PrivateKey
	writer                        ed25519.PublicKey
	scope                         string
}

func setupRetail(t *testing.T, custom ...func(*retailLab, map[string]any, map[string]string)) *retailLab {
	t.Helper()
	if os.Getenv("OFFICE_CORE") == "" {
		t.Skip("set OFFICE_CORE to run paired commerce tests")
	}
	socket, _ := fakeDstack(t)
	pair := func() ed25519.PrivateKey {
		_, k, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	seed := sha256.Sum256([]byte("app-root/ed25519/coeternal/company/commerce/receipt/v1"))
	l := &retailLab{t: t, director: pair(), manager: pair(), settlement: pair(), writer: ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey), reader: id}
	key := func(k ed25519.PrivateKey) string { return signing.PublicKeyLine(k.Public().(ed25519.PublicKey), "") }
	p := map[string]any{"name": "Synthetic Editions", "public_origin": "https://store.test", "checkout_origin": "https://buy.test", "control_origin": "https://admin.test", "director_key": key(l.director), "manager_key": key(l.manager), "writer_key": signing.PublicKeyLine(l.writer, ""), "recipients": id.Recipient().String(), "settlement_key": key(l.settlement)}
	overrides := map[string]string{}
	for _, edit := range custom {
		edit(l, p, overrides)
	}
	raw, err := jcs.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	l.scope = hex.EncodeToString(sum[:])
	path := filepath.Join(t.TempDir(), "public.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"COMMERCE_FILE": path, "COMMERCE_SHA256": l.scope, "COMMERCE_STATE_DIR": filepath.Join(t.TempDir(), "check"), "DSTACK_SOCKET": socket}
	for k, v := range overrides {
		env[k] = v
	}
	get := func(k string) string { return env[k] }
	l.shop, err = newCommerce(get)
	if err != nil {
		t.Fatal(err)
	}
	env["COMMERCE_SHA256"] = strings.Repeat("1", 64)
	if _, err = newCommerce(get); err == nil {
		t.Fatal("wrong policy pin")
	}
	l.config = core.Config{Commerce: l.shop.config, Data: t.TempDir(), Charter: "unused", SignerSocket: socket, Service: map[string]any{}}
	l.start()
	t.Cleanup(func() {
		if l.client != nil {
			l.client.Close()
		}
	})
	return l
}
func (l *retailLab) start() {
	l.t.Helper()
	if l.client != nil {
		l.client.Close()
	}
	c, _, err := core.Open(l.config)
	if err != nil {
		l.t.Fatal(err)
	}
	l.client = c
	l.handler = (&server{authority: c, commerce: l.shop}).routes()
}
func (l *retailLab) request(method, path string, body any) *httptest.ResponseRecorder {
	var b bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&b).Encode(body)
	}
	r := httptest.NewRequest(method, "https://"+path, &b)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	l.handler.ServeHTTP(w, r)
	return w
}
func (l *retailLab) command(revision int, change map[string]any) map[string]any {
	body := map[string]any{"scope": l.scope, "revision": revision, "expires_at": time.Now().Unix() + 120, "change": change}
	b, err := jcs.Marshal(body)
	if err != nil {
		l.t.Fatal(err)
	}
	sign := func(k ed25519.PrivateKey) string { return signing.SSHSign(k, "coeternal-commerce-command-v1", b) }
	packet := map[string]any{"body": body, "director": sign(l.director)}
	if change["action"] == "catalog" {
		packet["manager"] = sign(l.manager)
	}
	if change["action"] == "expire" {
		packet["settlement"] = signing.SSHSign(l.settlement, "coeternal-commerce-expiration-v1", b)
	}
	return packet
}
func (l *retailLab) apply(rev int, change map[string]any) {
	l.t.Helper()
	if w := l.request("POST", "admin.test/apply", l.command(rev, change)); w.Code != 200 {
		l.t.Fatalf("revision %d: %d", rev, w.Code)
	}
}

func TestCommerceSignedStore(t *testing.T) {
	l := setupRetail(t)
	type obj = map[string]any
	product := obj{"sku": "shirt", "product_id": "shirt-1", "kind": "print", "variant_id": 42, "title": "Blue <shirt>", "description": "Linen", "terms": "Delivery included", "picture": "iVBORw0KGgo=", "max_supply": 1, "price_cents": 1250}
	catalog := obj{"action": "catalog", "copy": "## At the harbor", "products": []any{product}, "until": time.Now().Unix() + 3600}
	open := obj{"action": "switch", "open": true}
	bad := l.command(0, catalog)
	bad["manager"] = bad["director"]
	if l.request("POST", "admin.test/apply", bad).Code != 409 {
		t.Fatal("one signer claimed both roles")
	}
	l.apply(0, catalog)
	if l.request("POST", "admin.test/apply", l.command(0, open)).Code != 409 {
		t.Fatal("replayed control")
	}
	l.apply(1, open)
	for _, path := range []string{"store.test/entries", "buy.test/private", "admin.test/shop/products", "STORE.test/health", "store.test:443/health"} {
		if l.request("GET", path, nil).Code != 404 {
			t.Fatal("cross-host leak", path)
		}
	}
	page := l.request("GET", "store.test/", nil)
	match := regexp.MustCompile(`/buy/shirt/([a-f0-9]{64})`).FindStringSubmatch(page.Body.String())
	if page.Code != 200 || len(match) != 2 || !strings.Contains(page.Body.String(), "12.50") || strings.Contains(page.Body.String(), "<shirt>") {
		t.Fatal("unusable listing")
	}
	var delta map[string]any
	if l.client.Call("commerce", obj{"op": "catalog", "known": l.shop.digest}, &delta) != nil || delta["listings"] != nil || delta["available"] == nil {
		t.Fatal("warm read moved catalog images or lost current supply")
	}
	if l.request("GET", "buy.test"+match[0], nil).Code != 200 {
		t.Fatal("checkout unavailable")
	}
	cust := obj{"email": "private@example.test", "address_to": obj{"address1": "1 Test Lane", "address2": "", "city": "Testing", "first_name": "Alex", "last_name": "Buyer", "region": "CA", "country": "US", "zip": "90001"}}
	buy := func(key string) obj {
		return obj{"sku": "shirt", "offer_sha256": match[1], "agreed": true, "token": key, "customer": cust}
	}
	key := strings.Repeat("a", 64)
	var results [4]*httptest.ResponseRecorder
	var wg sync.WaitGroup
	for i := range results {
		wg.Go(func() { results[i] = l.request("POST", "buy.test/orders", buy(key)) })
	}
	wg.Wait()
	var order storefront.Result
	for _, w := range results {
		if w.Code != 200 || w.Body.String() != results[0].Body.String() || json.Unmarshal(w.Body.Bytes(), &order) != nil || order.Status != "received" || order.Invoice != nil {
			t.Fatal("concurrent idempotency")
		}
	}
	if !strings.Contains(l.request("GET", "store.test/", nil).Body.String(), "Sold out") {
		t.Fatal("stale stock on warm cache")
	}
	receipt, err := jcs.Marshal(order.Receipt)
	if err != nil || signing.SSHVerify(l.writer, "coeternal-storefront-receipt-v1", receipt, order.Signature) != nil {
		t.Fatal("invalid receipt")
	}
	var stored struct{ Sealed string }
	if l.client.Call("commerce", obj{"op": "receipt", "order_id": order.Receipt.OrderID}, &stored) != nil {
		t.Fatal("receipt lookup")
	}
	opening, err := private.Open([]byte(stored.Sealed), l.reader)
	if err != nil || opening["commitment"] != order.Receipt.CustomerCommitment {
		t.Fatal("private opening")
	}
	// Only the original private opening and an independent current payment
	// can authorize a placement. The payment cannot fund another order.
	var delivered obj
	input := obj{"op": "delivery", "effect": "quote", "order_id": order.Receipt.OrderID, "opening": opening}
	if l.client.Call("commerce", input, &delivered) != nil || delivered["item"] != "shirt-1" || delivered["variant"] != float64(42) || bytes.Contains(mustCommerceJSON(t, delivered), []byte("private@example.test")) {
		t.Fatal("bad delivery projection")
	}
	changed := obj{"value": opening["value"], "salt": "wrong", "commitment": opening["commitment"]}
	input["opening"] = changed
	if l.client.Call("commerce", input, nil) == nil {
		t.Fatal("altered private opening")
	}
	input["opening"] = opening
	input["effect"] = "place"
	evidence := obj{"schema": "coeternal.settlement/v1", "seller": "Spirit", "receipt_sha256": delivered["receipt_sha256"], "payment_sha256": strings.Repeat("f", 64), "amount_cents": 1250, "currency": "USD", "settled": true, "hold": false, "observed_at": time.Now().Unix()}
	input["settlement"] = evidence
	authorize := func(k ed25519.PrivateKey) {
		input["proof"] = signing.SSHSign(k, "coeternal-merchant-settlement-v1", mustCommerceJSON(t, evidence))
	}
	authorize(l.director)
	if l.client.Call("commerce", input, nil) == nil {
		t.Fatal("director substituted for settlement role")
	}
	evidence["hold"] = true
	authorize(l.settlement)
	if l.client.Call("commerce", input, nil) == nil {
		t.Fatal("adverse settlement accepted")
	}
	evidence["hold"] = false
	authorize(l.settlement)
	if l.client.Call("commerce", input, nil) != nil || l.client.Call("commerce", input, nil) == nil {
		t.Fatal("duplicate settlement binding")
	}
	input["effect"] = "release"
	if l.client.Call("commerce", input, nil) != nil {
		t.Fatal("verified release rejected")
	}
	evidence["payment_sha256"] = strings.Repeat("d", 64)
	authorize(l.settlement)
	if l.client.Call("commerce", input, nil) == nil {
		t.Fatal("different settlement used for release")
	}
	cust["email"] = "changed@example.test"
	if l.request("POST", "buy.test/orders", buy(key)).Code != 404 {
		t.Fatal("changed buyer")
	}
	cust["email"] = "private@example.test"
	l.apply(2, obj{"action": "revoke"})
	l.start()
	if l.request("POST", "buy.test/orders", buy(key)).Body.String() != results[0].Body.String() {
		t.Fatal("retry lost on restart")
	}
	product["sku"] = "replacement"
	l.apply(3, catalog)
	l.apply(4, open)
	if !strings.Contains(l.request("GET", "store.test/", nil).Body.String(), "Sold out") {
		t.Fatal("revision reset inventory")
	}
	l.apply(5, obj{"action": "record", "order_id": order.Receipt.OrderID, "outcome": "shipped", "evidence_sha256": strings.Repeat("e", 64)})
	if !strings.Contains(l.request("POST", "buy.test/status", obj{"token": key}).Body.String(), `"status":"shipped"`) {
		t.Fatal("missing fulfillment")
	}
	path := filepath.Join(l.config.Data, "commerce", "entries.jsonl")
	l.client.Close()
	l.client = nil
	raw, err := os.ReadFile(path)
	if err != nil || bytes.Count(raw, []byte("\n")) != 8 || bytes.Contains(raw, []byte("private@example.test")) || bytes.Contains(raw, []byte("1 Test Lane")) || bytes.Contains(raw, []byte(key)) {
		t.Fatal("private journal or duplicate order")
	}
	if err := os.WriteFile(path, raw[:bytes.IndexByte(raw, '\n')+1], 0600); err != nil {
		t.Fatal(err)
	}
	if c, _, err := core.Open(l.config); err == nil {
		c.Close()
		t.Fatal("rolled back order book")
	}
}

func mustCommerceJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := jcs.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCommerceStop(t *testing.T) {
	type obj = map[string]any
	l := setupRetail(t)
	product := obj{"sku": "one", "product_id": "cert", "kind": "certificate", "variant_id": nil, "title": "Signed edition", "description": "Example", "terms": "One copy", "picture": "iVBORw0KGgo=", "max_supply": 2, "price_cents": 300}
	catalog := obj{"action": "catalog", "copy": "For sale", "products": []obj{product}, "until": time.Now().Unix() + 600}
	open := obj{"action": "switch", "open": true}
	l.apply(0, catalog)
	l.apply(1, open)
	match := regexp.MustCompile(`/buy/one/([a-f0-9]{64})`).FindStringSubmatch(l.request("GET", "store.test/", nil).Body.String())
	if len(match) != 2 {
		t.Fatal("no approved offer")
	}
	key := strings.Repeat("f", 64)
	q := obj{"sku": "one", "agreed": true, "offer_sha256": match[1], "token": key, "customer": obj{"inscription": "synthetic"}}
	order := l.request("POST", "buy.test/orders", q)
	if order.Code != 200 {
		t.Fatal("test order")
	}
	l.shop.permit = func(string) bool { return false }
	blocked := func() {
		t.Helper()
		if l.request("GET", "store.test/", nil).Code != 404 || l.request("GET", "buy.test"+match[0], nil).Code != 404 ||
			l.request("POST", "buy.test/orders", q).Code != 404 || l.request("POST", "buy.test/status", obj{"token": strings.Repeat("e", 64)}).Code != 404 {
			t.Fatal("accepted intake during stop")
		}
		if w := l.request("POST", "buy.test/status", obj{"token": key}); w.Code != 200 || w.Body.String() != order.Body.String() {
			t.Fatal("lost private status")
		}
	}
	blocked()
	l.shop.permit = nil
	stop := l.shop.policy.path + ".stop"
	if err := os.WriteFile(stop, nil, 0600); err != nil {
		t.Fatal(err)
	}
	q["token"] = strings.Repeat("d", 64)
	blocked()
	for _, change := range []obj{catalog, open, {"action": "revoke", "open": true}, {"action": "switch", "open": false, "also": "publish"}} {
		if l.request("POST", "admin.test/apply", l.command(2, change)).Code != 409 {
			t.Fatal("unsafe withdrawal")
		}
	}
	// Direct calls must respect the same stop even if the Go check is stale.
	for _, call := range []obj{{"op": "control", "packet": l.command(2, open)}, {"op": "catalog"}, {"op": "accept", "request": q}, {"op": "lookup", "retry": q, "token": q["token"]}} {
		if l.client.Call("commerce", call, nil) == nil {
			t.Fatal("core ignored stop", call["op"])
		}
	}
	revoke := l.command(2, obj{"action": "revoke"})
	revoke["director"] = l.command(2, open)["director"]
	if l.request("POST", "admin.test/apply", revoke).Code != 409 {
		t.Fatal("unsigned withdrawal")
	}
	// Two valid withdrawals signed at the same revision can both narrow access.
	// Never admit a future command or a replay of an already consumed stop.
	stale := l.command(2, obj{"action": "revoke"})
	if l.request("POST", "admin.test/apply", l.command(4, obj{"action": "revoke"})).Code != 409 {
		t.Fatal("future revocation")
	}
	l.apply(2, obj{"action": "switch", "open": false})
	if l.request("POST", "admin.test/apply", stale).Code != 200 {
		t.Fatal("withdrawal lost to revision race")
	}
	l.start()
	if l.request("POST", "admin.test/apply", stale).Code != 409 {
		t.Fatal("replayed withdrawal")
	}
	blocked()
	if err := os.Remove(stop); err != nil {
		t.Fatal(err)
	}
	if l.request("POST", "admin.test/apply", l.command(4, open)).Code != 409 {
		t.Fatal("withdrawal lost on restart")
	}
}

func TestCommerceCheckpointSeparation(t *testing.T) {
	l := setupRetail(t)
	l.client.Close()
	l.client = nil
	var cfg map[string]any
	if err := json.Unmarshal(l.config.Commerce, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["checkpoint"] = filepath.Join(l.config.Data, "other")
	l.config.Commerce = mustCommerceJSON(t, cfg)
	if c, _, err := core.Open(l.config); err == nil {
		c.Close()
		t.Fatal("checkpoint inside Office volume")
	}
}

func TestCommerceCancellation(t *testing.T) {
	type obj = map[string]any
	l := setupRetail(t)
	p := obj{"sku": "item", "product_id": "p", "kind": "print", "variant_id": 2, "title": "One item", "description": "Example", "terms": "One", "picture": "iVBORw0KGgo=", "max_supply": 1, "price_cents": 300}
	l.apply(0, obj{"action": "catalog", "copy": "Local", "products": []obj{p}, "until": time.Now().Unix() + 600})
	l.apply(1, obj{"action": "switch", "open": true})
	c, err := (retail{l.client, l.shop}).Catalog(t.Context())
	if err != nil || len(c.Listings) != 1 {
		t.Fatal("catalog")
	}
	key := strings.Repeat("a", 64)
	q := obj{"sku": "item", "agreed": true, "offer_sha256": c.Listings[0].OfferSHA256, "token": key, "customer": obj{"email": "a@example.test", "address_to": obj{"first_name": "A", "last_name": "B", "address1": "1 Test Lane", "address2": "", "city": "Test", "country": "US", "region": "CA", "zip": "90001"}}}
	var order storefront.Result
	if json.Unmarshal(l.request("POST", "buy.test/orders", q).Body.Bytes(), &order) != nil {
		t.Fatal("no order")
	}
	id := order.Receipt.OrderID
	var stored struct{ Sealed string }
	if l.client.Call("commerce", obj{"op": "receipt", "order_id": id}, &stored) != nil {
		t.Fatal("receipt")
	}
	opening, err := private.Open([]byte(stored.Sealed), l.reader)
	if err != nil {
		t.Fatal(err)
	}
	h, _ := jcs.Hash(order.Receipt)
	evidence := obj{"schema": "coeternal.settlement/v1", "seller": "Spirit", "receipt_sha256": h, "payment_sha256": strings.Repeat("f", 64), "amount_cents": 300, "currency": "USD", "settled": true, "hold": false, "observed_at": time.Now().Unix()}
	proof := signing.SSHSign(l.settlement, "coeternal-merchant-settlement-v1", mustCommerceJSON(t, evidence))
	act := func(effect, provider string, want bool) {
		t.Helper()
		in := obj{"op": "delivery", "order_id": id, "opening": opening, "effect": effect, "settlement": evidence, "proof": proof, "provider": provider, "snapshot": strings.Repeat("b", 64)}
		if (l.client.Call("commerce", in, nil) == nil) != want {
			t.Fatal(effect)
		}
	}
	act("cancel", "printer", false)
	act("place", "", true)
	act("cancel", "printer", true)
	l.start()
	act("release", "", false)
	act("cancel", "printer", false)
	act("cancelled", "other", false)
	if !strings.Contains(l.request("POST", "buy.test/status", obj{"token": key}).Body.String(), "cancellation pending") {
		t.Fatal("unconfirmed cancellation")
	}
	act("cancelled", "printer", true)
	l.start()
	act("release", "", false)
	if !strings.Contains(l.request("POST", "buy.test/status", obj{"token": key}).Body.String(), "cancelled") {
		t.Fatal("lost cancellation")
	}
	if l.request("POST", "admin.test/apply", l.command(2, obj{"action": "record", "order_id": id, "outcome": "shipped", "evidence_sha256": h})).Code != 409 {
		t.Fatal("shipped after cancellation")
	}
}

func TestCommerceUnpaidHold(t *testing.T) {
	type obj = map[string]any
	l := setupRetail(t)
	deadline := time.Now().Add(4 * time.Second).Unix()
	p := obj{"sku": "one", "product_id": "p", "kind": "certificate", "variant_id": nil, "title": "Edition", "description": "Example", "terms": "One", "picture": "iVBORw0KGgo=", "max_supply": 1, "price_cents": 300, "payment_until": deadline}
	catalog := obj{"action": "catalog", "copy": "Local", "products": []obj{p}, "until": deadline}
	l.apply(0, catalog)
	open := obj{"action": "switch", "open": true}
	l.apply(1, open)
	c, err := (retail{l.client, l.shop}).Catalog(t.Context())
	if err != nil || len(c.Listings) != 1 || c.Listings[0].PaymentUntil != deadline {
		t.Fatal("catalog deadline")
	}
	offer := c.Listings[0].OfferSHA256
	if !strings.Contains(l.request("GET", "buy.test/buy/one/"+offer, nil).Body.String(), "Payment is due before") {
		t.Fatal("unpublished deadline")
	}
	token := strings.Repeat("a", 64)
	q := obj{"sku": "one", "agreed": true, "offer_sha256": offer, "token": token, "customer": obj{"inscription": "synthetic"}}
	var order storefront.Result
	if json.Unmarshal(l.request("POST", "buy.test/orders", q).Body.Bytes(), &order) != nil || order.Receipt.PaymentUntil != deadline {
		t.Fatal("missing deadline")
	}
	h, _ := jcs.Hash(order.Receipt)
	expiry := obj{"action": "expire", "order_id": order.Receipt.OrderID, "receipt_sha256": h, "evidence_sha256": strings.Repeat("e", 64), "unpaid_and_uncollectible": true, "observed_at": deadline - 1}
	refuse := func(packet obj) {
		t.Helper()
		if l.request("POST", "admin.test/apply", packet).Code != 409 {
			t.Fatal("premature release")
		}
	}
	refuse(l.command(2, expiry))
	// A new offer cannot erase the first order or its payment deadline.
	delete(p, "payment_until")
	catalog["until"] = deadline + 600
	l.apply(2, catalog)
	l.apply(3, open)
	time.Sleep(time.Until(time.Unix(deadline, 0)))
	if !strings.Contains(l.request("GET", "store.test/", nil).Body.String(), "Sold out") {
		t.Fatal("time alone released hold")
	}
	refuse(l.command(4, expiry))
	expiry["observed_at"] = time.Now().Unix()
	bad := l.command(4, expiry)
	bad["settlement"] = bad["director"]
	refuse(bad)
	expiry["unpaid_and_uncollectible"] = false
	refuse(l.command(4, expiry))
	expiry["unpaid_and_uncollectible"] = true
	l.apply(4, expiry)
	l.start()
	refuse(l.command(5, expiry))
	if !strings.Contains(l.request("POST", "buy.test/status", obj{"token": token}).Body.String(), `"status":"expired"`) || !strings.Contains(l.request("GET", "store.test/", nil).Body.String(), "Checkout") {
		t.Fatal("expiry did not survive restart")
	}
}
