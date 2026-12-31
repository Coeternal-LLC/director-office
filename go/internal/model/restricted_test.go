package model

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func fixedClient(t *testing.T, base string) *Client {
	t.Helper()
	provider := map[string]any{"aci_verified": true}
	ep := Endpoint{BaseURL: base, Model: "fixed", APIKey: "synthetic-direct", Timeout: 3 * time.Second, Params: map[string]any{"provider": provider}}
	c, err := NewRestricted(ep)
	if err != nil {
		t.Fatal(err)
	}
	provider["aci_verified"] = false
	c.Describe()["params"].(map[string]any)["provider"].(map[string]any)["aci_verified"] = false
	if c.Describe()["params"].(map[string]any)["provider"].(map[string]any)["aci_verified"] != true {
		t.Fatal("external mutation changed procedure")
	}
	c.receiptWaits = []time.Duration{0}
	return c
}

func TestRestrictedNoRedirectOrOverride(t *testing.T) {
	var attempts atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		if r.URL.Path != "/chat/completions" {
			t.Error("redirect followed")
			return
		}
		http.Redirect(w, r, "/unassigned", http.StatusTemporaryRedirect)
	}))
	defer s.Close()
	c := fixedClient(t, s.URL)
	transport := c.http.Transport.(*http.Transport)
	if transport.Proxy != nil || !transport.DisableKeepAlives || transport.Protocols.HTTP2() {
		t.Fatal("implicit transport routing or retries enabled")
	}
	for _, k := range []string{"model", "provider", "messages", "seed", "stream"} {
		if _, err := c.CompleteWith(nil, map[string]any{k: "unassigned"}); err == nil {
			t.Fatal("override accepted", k)
		}
	}
	if _, err := c.Complete(nil); err == nil || attempts.Load() != 1 {
		t.Fatal("unexpected provider call count")
	}
}

func TestRestrictedReceipts(t *testing.T) {
	for _, id := range []string{"", "../other", "r?token=other", "r%2Fother", "..", "safe-2"} {
		var requests atomic.Int32
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			switch r.URL.Path {
			case "/chat/completions":
				w.Header().Set("x-aci-version", "aci/1")
				if id != "" {
					w.Header().Set("x-receipt-id", id)
				}
				io.WriteString(w, `{"id":"fallback","choices":[{}]}`)
			case "/aci/receipts/fallback", "/aci/receipts/safe-2":
				io.WriteString(w, `{"ok":true}`)
			default:
				t.Error("unexpected authenticated lookup")
			}
		}))
		c := fixedClient(t, s.URL)
		call, err := c.Complete(nil)
		s.Close()
		if err != nil {
			t.Fatal(err)
		}
		if id == "" || id == "safe-2" {
			if requests.Load() != 2 || ReceiptStatus(call) != "fetched" {
				t.Fatal("missing intended receipt")
			}
		} else if requests.Load() != 1 || ReceiptStatus(call) != "fetch failed" {
			t.Fatal("malformed lookup accepted")
		}
	}
}
