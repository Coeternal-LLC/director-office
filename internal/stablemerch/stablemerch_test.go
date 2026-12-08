package stablemerch

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/Coeternal-LLC/director-office/internal/eth"
)

func account(t *testing.T) *eth.Account {
	k, _ := hex.DecodeString(strings.Repeat("11", 32))
	a, err := eth.NewAccount(k)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// Vectors from viem 2 and @x402/extensions 2.33.0 (testdata, made with the same key).
func TestPersonalSignMatchesViem(t *testing.T) {
	var v struct{ Address, Msg, Sig string }
	b, _ := os.ReadFile("testdata/personal_sign.json")
	json.Unmarshal(b, &v)
	a := account(t)
	if a.Hex() != v.Address {
		t.Fatal(a.Hex(), v.Address)
	}
	if got := a.PersonalSign([]byte(v.Msg)); got != v.Sig {
		t.Fatalf("signature\n got %s\nwant %s", got, v.Sig)
	}
	if who, err := eth.PersonalSigner([]byte(v.Msg), v.Sig); err != nil || who != a.Address {
		t.Fatal(who, err)
	}
}

func TestSignMatchesX402(t *testing.T) {
	var v struct {
		Message string
		Payload map[string]any
		Header  string
	}
	b, _ := os.ReadFile("testdata/siwx.json")
	json.Unmarshal(b, &v)
	p := v.Payload
	str := func(k string) *string { s := p[k].(string); return &s }
	c := Challenge{Info: ChallengeInfo{Domain: p["domain"].(string), URI: p["uri"].(string), Statement: str("statement"),
		Version: "1", Nonce: p["nonce"].(string), IssuedAt: p["issuedAt"].(string), ExpirationTime: str("expirationTime"),
		Resources: []string{p["resources"].([]any)[0].(string)}},
		SupportedChains: []SupportedChain{{ChainID: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", Type: "ed25519"},
			{ChainID: "eip155:8453", Type: "eip191"}}}
	msg, err := SIWEMessage(c.Info, account(t).Hex(), "eip155:8453")
	if err != nil || msg != v.Message {
		t.Fatalf("message\n got %q\nwant %q", msg, v.Message)
	}
	h, err := Sign(c, account(t), "https://stablemerch.dev/api/catalog")
	if err != nil {
		t.Fatal(err)
	}
	var got, want map[string]any
	gb, _ := base64.StdEncoding.DecodeString(h)
	wb, _ := base64.StdEncoding.DecodeString(v.Header)
	json.Unmarshal(gb, &got)
	json.Unmarshal(wb, &want)
	g, _ := json.Marshal(got)
	w, _ := json.Marshal(want)
	if !bytes.Equal(g, w) {
		t.Fatalf("payload\n got %s\nwant %s", g, w)
	}
	// Without a statement, SIWE leaves an empty line where it would be.
	c.Info.Statement = nil
	m2, _ := SIWEMessage(c.Info, "0xabc", "eip155:1")
	if !strings.Contains(m2, "0xabc\n\n\nURI: ") {
		t.Fatalf("%q", m2)
	}
	// A challenge for another site is refused.
	if _, err := Sign(c, account(t), "https://evil.example/api/catalog"); err == nil {
		t.Fatal("signed a challenge for another origin")
	}
}

func TestClientSignsInOnChallenge(t *testing.T) {
	a := account(t)
	var srv *httptest.Server
	var signedIn, prepared map[string]any
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := r.Header.Get(HeaderSIWX)
		if h == "" {
			host := strings.TrimPrefix(srv.URL, "https://")
			ch := map[string]any{"x402Version": 2, "accepts": []any{}, "extensions": map[string]any{"sign-in-with-x": map[string]any{
				"info": map[string]any{"domain": host, "uri": srv.URL + r.URL.Path, "version": "1", "nonce": "abcdefgh123",
					"issuedAt": "2026-12-08T09:00:00.000Z"},
				"supportedChains": []any{map[string]any{"chainId": "eip155:8453", "type": "eip191"}}}}}
			b, _ := json.Marshal(ch)
			w.Header().Set("PAYMENT-REQUIRED", base64.StdEncoding.EncodeToString(b))
			w.WriteHeader(402)
			return
		}
		b, _ := base64.StdEncoding.DecodeString(h)
		json.Unmarshal(b, &signedIn)
		info := ChallengeInfo{Domain: signedIn["domain"].(string), URI: signedIn["uri"].(string), Version: "1",
			Nonce: signedIn["nonce"].(string), IssuedAt: signedIn["issuedAt"].(string)}
		msg, _ := SIWEMessage(info, signedIn["address"].(string), "eip155:8453")
		if who, err := eth.PersonalSigner([]byte(msg), signedIn["signature"].(string)); err != nil || who != a.Address {
			w.WriteHeader(401)
			return
		}
		switch {
		case r.URL.Path == "/api/catalog":
			w.Write([]byte(`{"products":[{"slug":"shirt"}]}`))
		case strings.HasSuffix(r.URL.Path, "/prepare-order"):
			json.NewDecoder(r.Body).Decode(&prepared)
			w.Write([]byte(`{"draft":{"id":"d1","status":"order_ready"}}`))
		default:
			w.WriteHeader(404)
			w.Write([]byte(`{"error":{"code":"NOT_FOUND","message":"no"}}`))
		}
	}))
	defer srv.Close()
	c, err := New(srv.URL, a)
	if err != nil {
		t.Fatal(err)
	}
	c.HTTP = srv.Client()
	cat, err := c.Catalog()
	if err != nil || cat["products"] == nil {
		t.Fatal(cat, err)
	}
	if signedIn["address"] != a.Hex() || signedIn["chainId"] != "eip155:8453" {
		t.Fatal(signedIn)
	}
	if _, err := c.PrepareOrder("d1", Destination{FullName: "A B", StreetAddress: "1 Main St", Locality: "Town",
		Region: "DE", PostalCode: "19958", Country: "US"}); err != nil {
		t.Fatal(err)
	}
	d := prepared["fulfillment"].(map[string]any)["methods"].([]any)[0].(map[string]any)["destinations"].([]any)[0].(map[string]any)
	if prepared["draft_id"] != "d1" || d["postal_code"] != "19958" || d["id"] != "ship-to" {
		t.Fatal(prepared)
	}
	_, err = c.Draft("nope")
	if e, ok := err.(*Error); !ok || e.Status != 404 || e.Code != "NOT_FOUND" {
		t.Fatal(err)
	}
	if _, err := c.Draft("../x"); err == nil {
		t.Fatal("bad id accepted")
	}
}
