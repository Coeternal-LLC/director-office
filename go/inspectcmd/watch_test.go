package inspectcmd

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
	"github.com/Coeternal-LLC/director-office/go/internal/observe"
)

func TestWatchOIDCOutageReplayAndRecovery(t *testing.T) {
	repo, dir := t.TempDir(), t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Chmod(dir, 0700))
	marshal := func(v any) []byte { b, err := json.Marshal(v); must(err); return b }
	type obj = map[string]any
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	must(err)
	enc := base64.RawURLEncoding.EncodeToString
	keys := marshal(obj{"keys": []obj{{"kid": "fixture", "kty": "RSA", "n": enc(key.N.Bytes()), "e": enc(big.NewInt(int64(key.E)).Bytes())}}})
	must(os.WriteFile(filepath.Join(dir, "jwks.json"), keys, 0600))
	p := watchPolicy{"mirror", "https://example.test/health", "example/log", ".github/workflows/mirror.yml", "refs/heads/main", e.SHA(keys), 1, "", 120, 80}
	folder := observe.Dir(repo, p.Observer)
	must(os.MkdirAll(folder, 0700))
	path := filepath.Join(folder, "2026-12-30.jsonl")
	base := time.Date(2026, 12, 30, 8, 0, 0, 0, time.UTC)
	at := func(n int) time.Time { return base.Add(time.Duration(n) * time.Second) }
	makeLine := func(prev any, n int, up bool, entries int, mutate func(obj)) ([]byte, string) {
		obs := obj{"schema": observe.Schema, "observer": p.Observer, "time": at(n).Format(time.RFC3339), "prev_sha256": prev,
			"office": obj{"url": p.URL, "reachable": up, "http_status": map[bool]int{true: 200, false: 503}[up], "entries": entries, "ok": up}, "mirror": obj{"exit": 0}}
		h, err := observe.Hash(obs)
		must(err)
		claims := obj{"iss": observe.GitHubIssuer, "aud": observe.AudiencePrefix + h, "iat": at(n).Unix(), "nbf": at(n - 30).Unix(), "exp": at(n + 300).Unix(),
			"repository": p.Repository, "ref": p.Ref, "workflow_ref": p.Repository + "/" + p.Workflow + "@" + p.Ref}
		if mutate != nil {
			mutate(claims)
		}
		JWT := enc(marshal(obj{"alg": "RS256", "kid": "fixture"})) + "." + enc(marshal(claims))
		digest := sha256.Sum256([]byte(JWT))
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
		must(err)
		token := JWT + "." + enc(sig)
		return append(marshal(observe.Line{Observation: obs, Token: token}), '\n'), h
	}
	first, a := makeLine(nil, 0, true, 5, nil)
	second, b := makeLine(a, 30, false, 0, nil)
	third, c := makeLine(b, 135, true, 6, nil)
	p.Head = a
	pin := e.SHA(marshal(p))
	must(os.WriteFile(filepath.Join(dir, "watch-policy.json"), marshal(p), 0600))
	args := []string{"watch", repo, dir, pin}
	check := func(n int, status string, incident bool, count, changes int) {
		t.Helper()
		out, err := run(args, at(n))
		must(err)
		result := out.(obj)
		s := result["state"].(watchState)
		if s.Count != count || s.Feed != status || result["incident"] != incident || result["new_events"] != changes {
			t.Fatalf("got %+v want %s count %d new %d", s, status, count, changes)
		}
		if bytes.Contains(marshal(out), []byte("oidc")) || bytes.Contains(marshal(out), []byte("eyJ")) {
			t.Fatal("token retained")
		}
	}
	save := func(rows ...[]byte) { must(os.WriteFile(path, bytes.Join(rows, nil), 0600)) }
	check(0, "unavailable", true, 0, 1)
	save(first)
	check(5, "current", false, 1, 2)
	save(first, second)
	check(31, "current", true, 2, 1)
	check(75, "current", true, 2, 0)
	save(first, second, third)
	check(136, "current", false, 3, 2) // gap and recovery
	check(256, "stale", true, 3, 1)
	save(first, second)
	check(257, "truncated", true, 3, 1)
	alternate, _ := makeLine(b, 136, true, 6, nil)
	save(first, second, alternate)
	check(258, "fork", true, 3, 1)
	save(first, third)
	check(259, "invalid", true, 3, 1)
	for _, change := range []func(obj){
		func(c obj) { c["workflow_ref"] = "other" },
		func(c obj) { c["aud"] = "another audience" },
		func(c obj) { delete(c, "exp") },
		func(c obj) { c["nbf"] = at(264).Unix() },
	} {
		line, _ := makeLine(c, 260, true, 7, change)
		save(first, second, third, line)
		check(261, "invalid", true, 3, 0)
	}
	changed, _ := makeLine(c, 262, true, 4, nil)
	save(first, second, third, changed)
	check(262, "counter_regressed", true, 3, 1)
	next, _ := makeLine(c, 270, true, 8, nil)
	save(first, second, third, next)
	check(263, "invalid", true, 3, 1)
	check(271, "current", false, 4, 2)
	if _, err := run(args, at(265)); err == nil {
		t.Fatal("clock went backwards")
	}
	must(os.WriteFile(filepath.Join(dir, "jwks.json"), []byte("{}"), 0600))
	if _, err := run(args, at(272)); err == nil {
		t.Fatal("accepted substituted key set")
	}
}
