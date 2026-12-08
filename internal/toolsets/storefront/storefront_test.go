package storefront

import (
	"crypto/sha256"
	"fmt"
	"github.com/Coeternal-LLC/director-office/internal/entry"
	"github.com/Coeternal-LLC/director-office/internal/shop"
	"github.com/Coeternal-LLC/director-office/internal/tools"
	"io"
	"net/http"
	"strings"
	"testing"
)

type history []entry.Entry

func (h history) All() []entry.Entry { return h }

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestPublishAndFreeze(t *testing.T) {
	env := map[string]string{"SHOP": "testnet", "STOREFRONT_BUCKET": "demo-shop", "STOREFRONT_PUBLIC_URL": "https://demo.example", "STOREFRONT_ACCESS_KEY_ID": "test", "STOREFRONT_SECRET_ACCESS_KEY": "test-secret"}
	ts, _, err := New(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	p := ts.(*Publisher)
	prod := map[string]any{"id": "cert-test", "title": "Sample Certificate", "price_cents": 100.0, "max_supply": 10.0, "authorization_seq": 5.0}
	h := history{{"kind": "result", "seq": 6.0, "action": shop.ProductAction, "outcome": "success", "output": map[string]any{"result": map[string]any{"product": prod}}}}
	var body string
	p.client.Transport = transport(func(r *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		if r.Method != "PUT" || r.URL.Path != "/demo-shop/index.html" || r.Header.Get("Authorization") == "" || r.Header.Get("X-Amz-Content-Sha256") != fmt.Sprintf("%x", sha256.Sum256(b)) {
			t.Fatal("invalid upload")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(""))}, nil
	})
	p.UseLog(h)
	call := tools.Call{Name: "publish_storefront", Args: map[string]any{"product_id": "cert-test", "copy": "## Hello\n<script>alert(1)</script>"}}
	_, err = p.Run(call)
	if err != nil || strings.Contains(body, "<script>") || !strings.Contains(body, Origin+"/checkout?product=cert-test") || !strings.Contains(body, shop.Notice) {
		t.Fatal(err, body)
	}
	p.UseLog(append(h, entry.Entry{"kind": "result", "role": "director", "outcome": "success", "output": map[string]any{"decision": map[string]any{"form": Form, "status": "valid", "act": "freeze_storefront"}}}))
	if _, err = p.Run(call); err == nil {
		t.Fatal("published after freeze")
	}
	if _, err = p.Maintenance(); err != nil || strings.Contains(body, "/checkout") {
		t.Fatal(err, body)
	}
}

func TestBoardReplacementFreezesStore(t *testing.T) {
	result := entry.Entry{"kind": "result", "role": "director", "outcome": "success", "output": map[string]any{"decision": map[string]any{"form": "board review", "status": "valid", "act": "replace_manager"}}}
	if !Frozen([]entry.Entry{result}) {
		t.Fatal("valid replacement left checkout open")
	}
}
