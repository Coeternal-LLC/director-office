package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/core"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/office"
	"github.com/Coeternal-LLC/director-office/go/internal/private"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
	"github.com/Coeternal-LLC/director-office/go/internal/store"
)

func TestCommerceApprovedExport(t *testing.T) {
	bin := os.Getenv("L4_BIN")
	if bin == "" {
		t.Skip("set L4_BIN to run the paired Office admission")
	}
	type obj = map[string]any
	l := setupRetail(t)
	product := obj{"sku": "first", "product_id": "cert", "kind": "certificate", "variant_id": nil, "title": "Edition one", "description": "Local test", "terms": "Certificate only", "picture": "iVBORw0KGgo=", "max_supply": 1, "price_cents": 600}
	l.apply(0, obj{"action": "catalog", "copy": "One edition", "products": []obj{product}, "until": time.Now().Unix() + 600})
	l.apply(1, obj{"action": "switch", "open": true})
	page := l.request("GET", "store.test/", nil)
	match := regexp.MustCompile(`/buy/first/([a-f0-9]{64})`).FindStringSubmatch(page.Body.String())
	if len(match) != 2 {
		t.Fatal("missing certificate")
	}
	secret := "Synthetic private inscription"
	order := l.request("POST", "buy.test/orders", obj{"sku": "first", "agreed": true, "offer_sha256": match[1], "token": strings.Repeat("a", 64), "customer": obj{"inscription": secret}})
	var accepted struct {
		Receipt struct {
			ID string `json:"order_id"`
		}
	}
	if order.Code != 200 || json.Unmarshal(order.Body.Bytes(), &accepted) != nil || accepted.Receipt.ID == "" {
		t.Fatal("missing receipt")
	}
	l.client.Close()
	l.client = nil
	reviewer, k, _ := ed25519.GenerateKey(nil)
	witness, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	controls := obj{"witness": signing.PublicKeyLine(witness, ""), "reviewer": signing.PublicKeyLine(reviewer, ""), "evaluator": bin, "rules": []obj{{"company": "spirit", "account": "storefront", "capability": "1.5", "operation": "sealed_export", "unit": "", "ceiling": 0}}}
	digest := func(v any) string {
		h, e := jcs.Hash(v)
		if e != nil {
			t.Fatal(e)
		}
		return h
	}
	path := filepath.Join(t.TempDir(), "controls")
	if err := os.WriteFile(path, mustCommerceJSON(t, controls), 0600); err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("a", 48)
	env := map[string]string{"COMMERCE_FILE": l.shop.policy.path, "OFFICE_CONTROLS": path, "OFFICE_CONTROLS_SHA256": digest(controls)}
	h := sha256.Sum256([]byte(token))
	env["OFFICE_OPERATOR_SHA256"] = hex.EncodeToString(h[:])
	get := func(k string) string { return env[k] }
	conf := l.config
	conf.Checkpoint = filepath.Join(t.TempDir(), "office")
	conf.Charter = filepath.Join(t.TempDir(), "charter")
	if os.WriteFile(conf.Charter, []byte("synthetic"), 0600) != nil {
		t.Fatal("charter fixture")
	}
	s := &server{commerce: l.shop}
	if err := s.controls(&conf, get); err != nil {
		t.Fatal(err)
	}
	c, keys, err := core.Open(conf)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	s.authority = c
	st, err := store.FromCore(c)
	if err != nil {
		t.Fatal(err)
	}
	rs, names, err := private.ParseRecipients(l.reader.Recipient().String())
	if err != nil {
		t.Fatal(err)
	}
	s.office = &office.Office{Store: st, Service: conf.Service, Private: &office.PrivateFiles{Dir: filepath.Join(conf.Data, "private"), Recipients: rs, Names: names}}
	if _, err = s.office.AttestStartup(obj{"signing_keys": keys}); err != nil {
		t.Fatal(err)
	}
	if err = s.mountAdapters(get); err != nil {
		t.Fatal(err)
	}
	// Exercise the outer server stop with both real policies and an accepted
	// order. A dedicated status check remains possible, even after withdrawal.
	l.shop.permit = s.ops.permit
	l.handler = s.routes()
	if err = os.WriteFile(path+".stop", []byte("settlement\n"), 0600); err != nil {
		t.Fatal(err)
	}
	status := obj{"token": strings.Repeat("a", 64)}
	if w := l.request("POST", "buy.test/status", status); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), order.Body.Bytes()) {
		t.Fatal("private status unavailable on stop")
	}
	if l.request("GET", "buy.test/order", nil).Code != 200 || l.request("GET", "buy.test/private", nil).Code != 404 ||
		l.request("GET", "office.test/shop/products", nil).Code != 503 || l.request("GET", "store.test/", nil).Code != 404 {
		t.Fatal("stopped host dispatch")
	}
	if c.Call("commerce", obj{"op": "receipt", "order_id": accepted.Receipt.ID}, nil) == nil {
		t.Fatal("private export while stopped")
	}
	closeOrder := l.command(2, obj{"action": "switch", "open": false})
	if l.request("POST", "admin.test/apply", closeOrder).Code != 200 {
		t.Fatal("closure blocked")
	}
	if err = os.Remove(path + ".stop"); err != nil {
		t.Fatal(err)
	}
	req := obj{"adapter": "merchant", "mode": "prepare", "input": obj{"action": "export", "order_id": accepted.Receipt.ID, "nonce": "review"}}
	request := func(want int) obj {
		t.Helper()
		r := httptest.NewRequest("POST", "/operations", bytes.NewReader(mustCommerceJSON(t, req)))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.routes().ServeHTTP(w, r)
		if w.Code != want || strings.Contains(w.Body.String(), secret) {
			t.Fatalf("operator got %d want %d", w.Code, want)
		}
		var reply obj
		_ = json.Unmarshal(w.Body.Bytes(), &reply)
		return reply
	}
	now := time.Now().Unix()
	review := obj{"applicable_rule": "Verified", "power": "Verified", "separate_power": "Missing", "eligibility": "Verified", "combined_access": "Verified", "conditions": "Verified", "restrictions": "Verified", "specific": obj{"seller": "Verified", "terms": "Verified", "data-minimization": "Verified"}}
	body := obj{"proposal": request(200)["proposal"], "evidence": review, "sources_sha256": digest("test"), "cutoff": now, "expires": now + 400}
	req["mode"] = "reserve"
	req["proof"] = obj{"body": body, "signature": signing.SSHSign(k, "coeternal-operation-v1", []byte(digest(body)))}
	got := request(200)
	receipt, _ := got["receipt"].(obj)
	sealed, _ := receipt["sealed"].(string)
	if got["state"] != "recorded" || sealed == "" {
		t.Fatalf("unavailable export, state %v", got["state"])
	}
	opening, err := private.Open([]byte(sealed), l.reader)
	if err != nil || opening["value"].(obj)["inscription"] != secret {
		t.Fatal("wrong sealed copy")
	}
	request(409)
	public := mustCommerceJSON(t, s.office.Store.All())
	if bytes.Contains(public, []byte(secret)) || bytes.Contains(public, []byte(accepted.Receipt.ID)) || bytes.Contains(public, []byte(sealed)) {
		t.Fatal("private export in ordinary journal")
	}
}
