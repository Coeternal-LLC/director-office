package office

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/ghapp"
	"github.com/Coeternal-LLC/director-office/go/internal/private"
)

func githubOffice(t *testing.T, answers ...string) (*Office, string, *int) {
	t.Helper()
	minted := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/orgs/Coeternal-LLC/installation":
			w.Write([]byte(`{"id": 7}`))
		case r.URL.Path == "/app/installations/7/access_tokens":
			minted++
			var body struct {
				Repositories []string          `json:"repositories"`
				Permissions  map[string]string `json:"permissions"`
			}
			b, _ := io.ReadAll(r.Body)
			json.Unmarshal(b, &body)
			var repos []map[string]string
			for _, n := range body.Repositories {
				repos = append(repos, map[string]string{"name": n})
			}
			json.NewEncoder(w).Encode(map[string]any{"token": "ghs_do_not_log_this_token", "expires_at": "2026-12-11T09:00:00Z",
				"permissions": body.Permissions, "repositories": repos})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	app, err := ghapp.New("Iv1.test", "Coeternal-LLC", srv.URL, key)
	if err != nil {
		t.Fatal(err)
	}
	o, path := newOffice(t, signer(t))
	o.Model = &fakeModel{answers: answers}
	o.Guard = &private.Guard{}
	o.GitHub, o.GitHubNames = app, []string{"rachel", "ship", "claude"}
	return o, path, &minted
}

func shipGrant() Grant {
	return Grant{Requester: "ship", Repositories: []string{"director-office"},
		Permissions: map[string]string{"contents": "write", "pull_requests": "write"},
		Until:       time.Now().AddDate(0, 1, 0).Format("2006-01-02"), PerDay: 2, Purpose: "merge deploy pins"}
}

func TestGrantLifecycle(t *testing.T) {
	o, path, minted := githubOffice(t, "DECISION: grant\nfine", "DECISION: deny\nno", "DECISION: revoke\nok")
	_, res, refused, err := o.ProposeGrant("rachel", shipGrant())
	if err != nil || refused != "" {
		t.Fatal(refused, err)
	}
	gseq := int(res["seq"].(float64))
	gs := Grants(o.Store.All(), time.Now())
	if len(gs) != 1 || gs[0].Seq != gseq || gs[0].Requester != "ship" {
		t.Fatal(gs)
	}
	// denied grants never take force
	g2 := shipGrant()
	g2.Requester = "claude"
	if _, _, refused, err := o.ProposeGrant("rachel", g2); err != nil || refused != "" {
		t.Fatal(refused, err)
	}
	if len(Grants(o.Store.All(), time.Now())) != 1 {
		t.Fatal("a denied grant must not be in force")
	}

	// the requester gets a token; anyone else, or anything wider, is refused
	tok, _, refused, err := o.IssueToken("ship", gseq, nil, nil)
	if err != nil || refused != "" || tok.Value == "" {
		t.Fatal(refused, err)
	}
	if _, _, refused, _ := o.IssueToken("claude", gseq, nil, nil); refused == "" {
		t.Fatal("another requester must be refused")
	}
	if _, _, refused, _ := o.IssueToken("ship", gseq, []string{"company-log"}, nil); refused == "" {
		t.Fatal("a repository outside the grant must be refused")
	}
	if _, _, refused, _ := o.IssueToken("ship", gseq, nil, map[string]string{"workflows": "write"}); refused == "" {
		t.Fatal("a permission outside the grant must be refused")
	}
	if _, _, refused, err := o.IssueToken("ship", gseq, nil, map[string]string{"contents": "read"}); err != nil || refused != "" {
		t.Fatal("a narrower token should be issued:", refused, err)
	}
	if _, _, refused, _ := o.IssueToken("ship", gseq, nil, nil); !strings.Contains(refused, "a day") {
		t.Fatal("per-day limit:", refused)
	}
	if *minted != 2 {
		t.Fatalf("GitHub asked %d times, want 2", *minted)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "ghs_do_not_log_this_token") {
		t.Fatal("a token reached the log")
	}

	// revoked grants end
	if _, _, refused, err := o.ProposeRevoke("rachel", gseq, "done"); err != nil || refused != "" {
		t.Fatal(refused, err)
	}
	if len(Grants(o.Store.All(), time.Now())) != 0 {
		t.Fatal("a revoked grant must not be in force")
	}
	if _, _, refused, _ := o.IssueToken("ship", gseq, nil, nil); refused == "" {
		t.Fatal("no token after revocation")
	}
}

func TestGrantLimitsInCode(t *testing.T) {
	o, _, _ := githubOffice(t)
	bad := []func(g *Grant){
		func(g *Grant) { g.Requester = "stranger" },
		func(g *Grant) { g.Permissions = map[string]string{"administration": "write"} },
		func(g *Grant) { g.Until = time.Now().AddDate(1, 0, 0).Format("2006-01-02") },
		func(g *Grant) { g.Until = "2020-01-01" },
		func(g *Grant) { g.PerDay = 0 },
		func(g *Grant) { g.PerDay = MaxTokensPerDay + 1 },
		func(g *Grant) { g.Purpose = "" },
	}
	for i, f := range bad {
		g := shipGrant()
		f(&g)
		if _, _, refused, err := o.ProposeGrant("rachel", g); err != nil || refused == "" {
			t.Errorf("case %d should be refused before the Director is asked", i)
		}
	}
	if o.Store.Len() != 0 {
		t.Fatal("refused proposals must not reach the Director or the log")
	}
}

func TestGrantExpires(t *testing.T) {
	o, _, _ := githubOffice(t, "DECISION: grant")
	if _, _, _, err := o.ProposeGrant("rachel", shipGrant()); err != nil {
		t.Fatal(err)
	}
	if len(Grants(o.Store.All(), time.Now().AddDate(0, 2, 0))) != 0 {
		t.Fatal("a grant past its date must not be in force")
	}
}

func TestAdoptGitHubApp(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	pemKey := string(pemOf(key))
	owner, served := "Coeternal-LLC", 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served++
		json.NewEncoder(w).Encode(map[string]any{"id": 42, "slug": "coeternal-office", "client_id": "Iv23x",
			"html_url": "https://github.com/apps/coeternal-office", "pem": pemKey,
			"client_secret": "client_secret_value_123", "webhook_secret": "webhook_secret_value_123",
			"owner":       map[string]any{"login": owner, "type": "Organization"},
			"permissions": map[string]any{"contents": "write", "metadata": "read"}})
	}))
	defer srv.Close()
	o, path := newOffice(t, signer(t))
	o.Guard = &private.Guard{}
	held := filepath.Join(t.TempDir(), "github-app.json")
	o.GitHubSetup = GitHubSetup{Org: "Coeternal-LLC", API: srv.URL, Name: "coeternal-office",
		OfficeURL: "https://office.example", HeldPath: held}

	if _, _, refused, _ := o.AdoptGitHubApp("code1"); refused == "" || served != 0 {
		t.Fatal("outside a TEE the office must not take the key")
	}
	o.GitHubSetup.Seal = bytes.Repeat([]byte{3}, 32)
	owner = "intruder"
	if _, _, refused, err := o.AdoptGitHubApp("code1"); refused == "" || err != nil {
		t.Fatal("an App owned elsewhere must be refused:", refused, err)
	}
	if _, err := os.Stat(held); err == nil || o.GitHub != nil {
		t.Fatal("a refused App's key must not be kept")
	}
	owner = "Coeternal-LLC"
	res, h, refused, err := o.AdoptGitHubApp("code2")
	if err != nil || refused != "" {
		t.Fatal(refused, err)
	}
	if o.GitHub == nil || h.Fingerprint != ghapp.Fingerprint(key) {
		t.Fatal("App not held")
	}
	out := res["output"].(map[string]any)
	if out["key_fingerprint"] != h.Fingerprint {
		t.Fatal(out)
	}
	raw, _ := os.ReadFile(path)
	for _, secret := range []string{"PRIVATE KEY", "client_secret_value_123", "webhook_secret_value_123"} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("a secret reached the log:", secret)
		}
	}
	file, _ := os.ReadFile(held)
	if strings.Contains(string(file), "PRIVATE KEY") {
		t.Fatal("the key is on disk unsealed")
	}
	if _, _, refused, _ := o.AdoptGitHubApp("code3"); refused == "" {
		t.Fatal("a second App must be refused")
	}

	if p := entry.VerifyChain(o.Store.All(), false); len(p) > 0 {
		t.Fatal(p)
	}

	// a restart reopens the sealed key; a different seal key cannot
	o.GitHub = nil
	if h2, err := o.LoadGitHubApp(); err != nil || o.GitHub == nil || h2.AppID != 42 {
		t.Fatal(h2, err)
	}
	o.GitHub, o.GitHubSetup.Seal = nil, bytes.Repeat([]byte{4}, 32)
	if _, err := o.LoadGitHubApp(); err == nil || o.GitHub != nil {
		t.Fatal("another TEE's seal must not open the key")
	}
}

func pemOf(k *rsa.PrivateKey) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
}
