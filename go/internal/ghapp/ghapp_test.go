package ghapp

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var testKey, _ = rsa.GenerateKey(rand.Reader, 2048)

func pemKey() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(testKey)})
}

func checkJWT(t *testing.T, h string) {
	t.Helper()
	parts := strings.Split(strings.TrimPrefix(h, "Bearer "), ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", h)
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&testKey.PublicKey, crypto.SHA256, sum[:], sig); err != nil {
		t.Fatal("JWT signature:", err)
	}
	p, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var c map[string]any
	json.Unmarshal(p, &c)
	if c["iss"] != "Iv1.test" {
		t.Fatal(c)
	}
}

func TestCheckScope(t *testing.T) {
	ok := map[string]string{"contents": "write", "pull_requests": "write"}
	if why := CheckScope([]string{"work-site"}, ok); why != "" {
		t.Fatal(why)
	}
	for _, c := range []struct {
		repos []string
		perms map[string]string
	}{
		{nil, ok},
		{[]string{"Director-Office"}, ok},
		{[]string{"a", "A"}, ok},
		{[]string{"a"}, map[string]string{"actions": "write"}},
		{[]string{"a"}, map[string]string{"workflows": "write"}},
		{[]string{"Coeternal-LLC/director-office"}, ok},
		{[]string{"a", "a"}, ok},
		{[]string{"a"}, nil},
		{[]string{"a"}, map[string]string{"administration": "write"}},
		{[]string{"a"}, map[string]string{"secrets": "read"}},
		{[]string{"a"}, map[string]string{"environments": "read"}},
		{[]string{"a"}, map[string]string{"metadata": "write"}},
		{[]string{"a"}, map[string]string{"contents": "admin"}},
	} {
		if CheckScope(c.repos, c.perms) == "" {
			t.Errorf("%v %v should be refused", c.repos, c.perms)
		}
	}
}

func TestWithin(t *testing.T) {
	g := map[string]string{"contents": "write", "issues": "read"}
	if !Within([]string{"x"}, map[string]string{"contents": "read"}, []string{"x", "y"}, g) {
		t.Fatal("narrower should fit")
	}
	if Within([]string{"z"}, map[string]string{"contents": "read"}, []string{"x"}, g) {
		t.Fatal("other repo")
	}
	if Within([]string{"x"}, map[string]string{"issues": "write"}, []string{"x"}, g) {
		t.Fatal("higher level")
	}
	if Within([]string{"x"}, map[string]string{"actions": "read"}, []string{"x"}, g) {
		t.Fatal("permission not in grant")
	}
}

func fakeGitHub(t *testing.T, give map[string]string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		checkJWT(t, r.Header.Get("Authorization"))
		switch {
		case r.Method == "GET" && r.URL.Path == "/orgs/Coeternal-LLC/installation":
			w.Write([]byte(`{"id": 42}`))
		case r.Method == "POST" && r.URL.Path == "/app/installations/42/access_tokens":
			var body struct {
				Repositories []string          `json:"repositories"`
				Permissions  map[string]string `json:"permissions"`
			}
			b, _ := io.ReadAll(r.Body)
			json.Unmarshal(b, &body)
			perms := body.Permissions
			if give != nil {
				perms = give
			}
			perms["metadata"] = "read"
			var repos []map[string]string
			for _, n := range body.Repositories {
				repos = append(repos, map[string]string{"name": n})
			}
			json.NewEncoder(w).Encode(map[string]any{"token": "ghs_secret_token_value", "expires_at": "2026-12-11T09:00:00Z",
				"permissions": perms, "repositories": repos})
		default:
			http.NotFound(w, r)
		}
	}))
}

func TestMint(t *testing.T) {
	srv := fakeGitHub(t, nil)
	defer srv.Close()
	key, err := ParseKey(pemKey())
	if err != nil {
		t.Fatal(err)
	}
	a, err := New("Iv1.test", "Coeternal-LLC", srv.URL, key)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := a.Mint([]string{"work-site"}, map[string]string{"contents": "write"})
	if err != nil {
		t.Fatal(err)
	}
	if tok.Value != "ghs_secret_token_value" || tok.Repositories[0] != "work-site" || tok.Permissions["contents"] != "write" {
		t.Fatal(tok)
	}
	if _, err := a.Mint([]string{"work-site"}, map[string]string{"administration": "write"}); err == nil {
		t.Fatal("ceiling must refuse before GitHub is asked")
	}
}

func TestMintRefusesWiderToken(t *testing.T) {
	srv := fakeGitHub(t, map[string]string{"contents": "write", "issues": "write"})
	defer srv.Close()
	a, _ := New("Iv1.test", "Coeternal-LLC", srv.URL, testKey)
	if _, err := a.Mint([]string{"x"}, map[string]string{"contents": "write"}); err == nil {
		t.Fatal("a token wider than asked must not be handed out")
	}
}

func oidcToken(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": kid, "typ": "JWT"})
	p, _ := json.Marshal(claims)
	s := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	sum := sha256.Sum256([]byte(s))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return s + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestOIDC(t *testing.T) {
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]string{"kty": "RSA", "kid": "k1",
			"n": base64.RawURLEncoding.EncodeToString(testKey.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(testKey.E)).Bytes())}}})
	}))
	defer jwks.Close()
	ship := Rule{Name: "ship", Repository: "Coeternal-LLC/director-office",
		WorkflowRef: "Coeternal-LLC/director-office/.github/workflows/ship.yml@refs/heads/main", Environment: "production"}
	v, err := NewVerifier("coeternal-office", []Rule{ship})
	if err != nil {
		t.Fatal(err)
	}
	v.Issuer = jwks.URL
	now := time.Now().Unix()
	good := map[string]any{"iss": jwks.URL, "aud": "coeternal-office", "exp": now + 300, "nbf": now - 10,
		"repository": ship.Repository, "workflow_ref": ship.WorkflowRef, "ref": "refs/heads/main", "environment": "production"}
	if name, err := v.Verify(oidcToken(t, testKey, "k1", good)); err != nil || name != "ship" {
		t.Fatal(name, err)
	}
	with := func(k string, val any) map[string]any {
		m := map[string]any{}
		for a, b := range good {
			m[a] = b
		}
		m[k] = val
		return m
	}
	for _, bad := range []map[string]any{
		with("aud", "someone-else"),
		with("iss", "https://evil.example"),
		with("exp", now-600),
		with("environment", "staging"),
		with("workflow_ref", "Coeternal-LLC/director-office/.github/workflows/ship.yml@refs/heads/feature/x"),
		with("repository", "Coeternal-LLC/company-log"),
	} {
		if _, err := v.Verify(oidcToken(t, testKey, "k1", bad)); err == nil {
			t.Errorf("should refuse %v", bad)
		}
	}
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	if _, err := v.Verify(oidcToken(t, other, "k1", good)); err == nil {
		t.Fatal("a token signed by another key must be refused")
	}
}
