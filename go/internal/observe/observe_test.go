package observe

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var rule = Rule{Repository: "Coeternal-LLC/company-log", Workflow: ".github/workflows/mirror.yml", Ref: "refs/heads/main"}

// fakeGitHub mints tokens the way GitHub does, with a test key.
type fakeGitHub struct {
	key    *rsa.PrivateKey
	claims map[string]any
}

func newFake(t *testing.T) *fakeGitHub {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeGitHub{key: k, claims: map[string]any{"iss": GitHubIssuer, "repository": rule.Repository,
		"ref": rule.Ref, "workflow_ref": rule.Repository + "/" + rule.Workflow + "@" + rule.Ref, "run_id": "123"}}
}

func (f *fakeGitHub) token(aud string) (string, error) {
	c := map[string]any{"aud": aud, "iat": float64(time.Now().Unix())}
	for k, v := range f.claims {
		c[k] = v
	}
	h, _ := json.Marshal(map[string]any{"alg": "RS256", "kid": "k1", "typ": "JWT"})
	b, _ := json.Marshal(c)
	signing := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(b)
	d := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, d[:])
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig), err
}

func (f *fakeGitHub) jwks(t *testing.T) JWKS {
	doc, _ := json.Marshal(map[string]any{"keys": []any{map[string]any{"kid": "k1", "kty": "RSA",
		"n": base64.RawURLEncoding.EncodeToString(f.key.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(f.key.E)).Bytes())}}})
	k, err := ParseJWKS(doc)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestRecordAndCheck(t *testing.T) {
	gh, repo := newFake(t), t.TempDir()
	for _, up := range []bool{true, false, true} {
		if _, err := Record(repo, "mirror", map[string]any{"office": map[string]any{"reachable": up}}, gh.token); err != nil {
			t.Fatal(err)
		}
	}
	n, p := Check(repo, "mirror", gh.jwks(t), rule)
	if n != 3 || len(p) != 0 {
		t.Fatal(n, p)
	}
	files, _ := filepath.Glob(filepath.Join(Dir(repo, "mirror"), "*.jsonl"))
	raw, _ := os.ReadFile(files[0])
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")

	// Changing what was observed breaks GitHub's signature over it.
	os.WriteFile(files[0], []byte(strings.Replace(string(raw), `"reachable":false`, `"reachable":true`, 1)), 0o644)
	if _, p := Check(repo, "mirror", gh.jwks(t), rule); len(p) == 0 || !strings.Contains(strings.Join(p, " "), "not over this observation") {
		t.Fatal("an edited observation must fail:", p)
	}
	// Dropping a line from the middle breaks the chain.
	os.WriteFile(files[0], []byte(lines[0]+"\n"+lines[2]+"\n"), 0o644)
	if _, p := Check(repo, "mirror", gh.jwks(t), rule); len(p) == 0 || !strings.Contains(p[0], "does not follow") {
		t.Fatal("a dropped line must fail:", p)
	}
}

func TestTokenFromAnotherWorkflowRefused(t *testing.T) {
	gh, repo := newFake(t), t.TempDir()
	gh.claims["workflow_ref"] = rule.Repository + "/.github/workflows/other.yml@" + rule.Ref
	Record(repo, "mirror", map[string]any{"office": map[string]any{"reachable": true}}, gh.token)
	if _, p := Check(repo, "mirror", gh.jwks(t), rule); len(p) == 0 {
		t.Fatal("a token from another workflow must be refused")
	}
	other := newFake(t)
	if _, p := Check(repo, "mirror", other.jwks(t), rule); len(p) == 0 {
		t.Fatal("a token signed by another key must be refused")
	}
}
