package ghapp

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestManifestStaysUnderCeiling(t *testing.T) {
	m := Manifest("coeternal-office", "https://office.example/")
	perms := m["default_permissions"].(map[string]any)
	for p, lvl := range perms {
		if Ceiling[p] != lvl {
			t.Errorf("%s=%v not the ceiling's %s", p, lvl, Ceiling[p])
		}
	}
	if _, ok := perms["administration"]; ok {
		t.Fatal("administration in the manifest")
	}
	if m["redirect_url"] != "https://office.example/github/app/callback" || m["public"] != false {
		t.Fatal(m)
	}
	if h := m["hook_attributes"].(map[string]any); h["active"] != false {
		t.Fatal("webhook must be off")
	}
}

func TestConvertAndCheck(t *testing.T) {
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(testKey)})
	owner := "Coeternal-LLC"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/app-manifests/abc123/conversions" {
			w.WriteHeader(404)
			w.Write([]byte(`{"message":"Not Found"}`))
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"id": 99, "slug": "coeternal-office", "client_id": "Iv23test",
			"pem": string(pemKey), "client_secret": "cs", "webhook_secret": "ws",
			"owner":       map[string]any{"login": owner, "type": "Organization"},
			"permissions": map[string]any{"contents": "write", "metadata": "read"}})
	}))
	defer srv.Close()
	c, err := Convert(nil, srv.URL, "abc123")
	if err != nil {
		t.Fatal(err)
	}
	if why := CheckConversion(c, "coeternal-llc"); why != "" {
		t.Fatal(why)
	}
	if _, err := Convert(nil, srv.URL, "used"); err == nil {
		t.Fatal("a refused code must fail")
	}
	if _, err := Convert(nil, srv.URL, "../../x"); err == nil {
		t.Fatal("a malformed code must fail")
	}
	owner = "someone-else"
	c, _ = Convert(nil, srv.URL, "abc123")
	if CheckConversion(c, "Coeternal-LLC") == "" {
		t.Fatal("an App owned elsewhere must be refused")
	}
	c.Owner.Login, c.Permissions = "Coeternal-LLC", map[string]string{"administration": "write"}
	if CheckConversion(c, "Coeternal-LLC") == "" {
		t.Fatal("an App wider than the ceiling must be refused")
	}
}

func TestSealOpen(t *testing.T) {
	seal := bytes.Repeat([]byte{9}, 32)
	h := &Held{AppID: 1, ClientID: "Iv", Owner: "o", Fingerprint: Fingerprint(testKey)}
	if err := h.Seal(seal, []byte("pem bytes")); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(h.Sealed, []byte("pem bytes")) {
		t.Fatal("not sealed")
	}
	if got, err := h.Open(seal); err != nil || string(got) != "pem bytes" {
		t.Fatal(got, err)
	}
	if _, err := h.Open(bytes.Repeat([]byte{8}, 32)); err == nil {
		t.Fatal("another seal key must not open it")
	}
	h.ClientID = "other"
	if _, err := h.Open(seal); err == nil {
		t.Fatal("changing the App's identity fields must break the seal")
	}
}
