// Package observe records what an outside observer saw, such as whether the office answered when
// the mirror called, signed by GitHub rather than by any key of the company's or a person's.
//
// A GitHub Actions run can ask GitHub for an OIDC token: a JWT that GitHub signs, naming the
// repository, workflow, commit and run, with an audience the run chooses. An observation's
// audience is "coeternal-observation:" + its sha256, so GitHub's signature covers what was
// observed. Each line also carries the hash of the line before it, so lines cannot be dropped
// from the middle unnoticed. Lines live in observations/<observer>/YYYY-MM-DD.jsonl.
package observe

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

const (
	Schema         = "coeternal.observation/v1"
	AudiencePrefix = "coeternal-observation:"
	GitHubIssuer   = "https://token.actions.githubusercontent.com"
	GitHubJWKS     = GitHubIssuer + "/.well-known/jwks"
)

// Line is one observation and GitHub's token over it.
type Line struct {
	Observation map[string]any `json:"observation"`
	Token       string         `json:"github_oidc_token"`
}

// Hash is sha256 over the RFC 8785 form of an observation.
func Hash(obs map[string]any) (string, error) { return jcs.Hash(obs) }

// Dir is where an observer's lines live in a repo.
func Dir(repo, observer string) string { return filepath.Join(repo, "observations", observer) }

// Last returns the hash of an observer's newest line, or nil when there is none.
func Last(repo, observer string) (any, error) {
	files, _ := filepath.Glob(filepath.Join(Dir(repo, observer), "*.jsonl"))
	sort.Strings(files)
	for i := len(files) - 1; i >= 0; i-- {
		lines, err := Read(files[i])
		if err != nil {
			return nil, err
		}
		if len(lines) > 0 {
			return Hash(lines[len(lines)-1].Observation)
		}
	}
	return nil, nil
}

// Read reads a day file.
func Read(path string) ([]Line, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []Line
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) == "" {
			continue
		}
		v, err := jcs.Decode(bytes.Clone(sc.Bytes()))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		m, _ := v.(map[string]any)
		obs, _ := m["observation"].(map[string]any)
		out = append(out, Line{Observation: obs, Token: entry.Str(m["github_oidc_token"])})
	}
	return out, sc.Err()
}

// Probe asks an office whether it is up: GET /health, with status, latency and the version and
// entry count it reports.
func Probe(office string) map[string]any {
	hc := &http.Client{Timeout: 30 * time.Second}
	start := time.Now()
	out := map[string]any{"url": strings.TrimRight(office, "/") + "/health", "reachable": false}
	r, err := hc.Get(out["url"].(string))
	out["latency_ms"] = float64(time.Since(start).Milliseconds())
	if err != nil {
		out["error"] = err.Error()
		return out
	}
	defer r.Body.Close()
	out["http_status"] = float64(r.StatusCode)
	var h map[string]any
	b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	if json.Unmarshal(b, &h) == nil {
		out["version"], out["entries"], out["ok"] = h["version"], h["entries"], h["ok"]
	}
	out["reachable"] = r.StatusCode == http.StatusOK && h["ok"] == true
	return out
}

// Record builds an observation, gets GitHub's token over it, and appends it to today's file.
// getToken is GitHubToken in Actions.
func Record(repo, observer string, what map[string]any, getToken func(audience string) (string, error)) (*Line, error) {
	prev, err := Last(repo, observer)
	if err != nil {
		return nil, err
	}
	obs := map[string]any{"schema": Schema, "observer": observer, "time": entry.Now(), "prev_sha256": prev}
	for k, v := range what {
		obs[k] = v
	}
	plain, err := jcs.Plain(obs)
	if err != nil {
		return nil, err
	}
	obs = plain.(map[string]any)
	h, err := Hash(obs)
	if err != nil {
		return nil, err
	}
	tok, err := getToken(AudiencePrefix + h)
	if err != nil {
		return nil, fmt.Errorf("GitHub token: %w", err)
	}
	line := Line{Observation: obs, Token: tok}
	b, err := json.Marshal(line)
	if err != nil {
		return nil, err
	}
	dir := Dir(repo, observer)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, time.Now().UTC().Format("2006-01-02")+".jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		return nil, err
	}
	return &line, nil
}

// GitHubToken requests an OIDC token from inside a GitHub Actions job that has
// `permissions: id-token: write`.
func GitHubToken(audience string) (string, error) {
	u, tok := os.Getenv("ACTIONS_ID_TOKEN_REQUEST_URL"), os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	if u == "" || tok == "" {
		return "", fmt.Errorf("not in a GitHub Actions job with id-token: write")
	}
	req, _ := http.NewRequest(http.MethodGet, u+"&audience="+url.QueryEscape(audience), nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	r, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return "", err
	}
	defer r.Body.Close()
	var out struct {
		Value string `json:"value"`
	}
	if err := json.NewDecoder(r.Body).Decode(&out); err != nil || out.Value == "" {
		return "", fmt.Errorf("HTTP %d, no token", r.StatusCode)
	}
	return out.Value, nil
}

// JWKS is GitHub's token signing keys: kid -> key.
type JWKS map[string]*rsa.PublicKey

// ParseJWKS reads a JWKS document.
func ParseJWKS(b []byte) (JWKS, error) {
	var doc struct {
		Keys []struct {
			Kid, Kty, N, E string
		} `json:"keys"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	out := JWKS{}
	for _, k := range doc.Keys {
		if k.Kty != "RSA" {
			continue
		}
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil {
			continue
		}
		out[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	}
	return out, nil
}

// Rule is what a token's claims must say for an observer.
type Rule struct {
	Repository string // e.g. Coeternal-LLC/company-log
	Workflow   string // workflow file path, e.g. .github/workflows/mirror.yml
	Ref        string // e.g. refs/heads/main
}

// VerifyToken checks a token's RS256 signature against keys, its issuer, its audience against the
// observation's hash, and its claims against rule; it returns the claims.
func VerifyToken(token string, obs map[string]any, keys JWKS, rule Rule) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("not a JWT")
	}
	hb, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	cb, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	sig, err3 := base64.RawURLEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, fmt.Errorf("bad JWT encoding")
	}
	var head struct{ Alg, Kid string }
	var claims map[string]any
	if json.Unmarshal(hb, &head) != nil || json.Unmarshal(cb, &claims) != nil {
		return nil, fmt.Errorf("bad JWT JSON")
	}
	key := keys[head.Kid]
	if head.Alg != "RS256" || key == nil {
		return nil, fmt.Errorf("unknown key %q (alg %s); the JWKS given may be older or newer than the token", head.Kid, head.Alg)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig); err != nil {
		return claims, fmt.Errorf("signature invalid")
	}
	h, err := Hash(obs)
	if err != nil {
		return claims, err
	}
	if claims["iss"] != GitHubIssuer {
		return claims, fmt.Errorf("issuer %v", claims["iss"])
	}
	if claims["aud"] != AudiencePrefix+h {
		return claims, fmt.Errorf("token is not over this observation")
	}
	wantWorkflow := rule.Repository + "/" + rule.Workflow + "@" + rule.Ref
	if claims["repository"] != rule.Repository || claims["ref"] != rule.Ref || claims["workflow_ref"] != wantWorkflow {
		return claims, fmt.Errorf("token from %v %v %v, want %s", claims["repository"], claims["workflow_ref"], claims["ref"], wantWorkflow)
	}
	// The observation's time must fall within the token's life (GitHub tokens last minutes).
	if t, err := time.Parse(time.RFC3339Nano, entry.Str(obs["time"])); err == nil {
		iat, _ := claims["iat"].(float64)
		if d := t.Sub(time.Unix(int64(iat), 0)); d > 10*time.Minute || d < -10*time.Minute {
			return claims, fmt.Errorf("observation time is %v from the token's issue time", d)
		}
	}
	return claims, nil
}

// Check verifies every line of an observer: each token, and the chain of prev_sha256.
func Check(repo, observer string, keys JWKS, rule Rule) (n int, problems []string) {
	files, _ := filepath.Glob(filepath.Join(Dir(repo, observer), "*.jsonl"))
	sort.Strings(files)
	var prev any
	for _, f := range files {
		lines, err := Read(f)
		if err != nil {
			return n, append(problems, err.Error())
		}
		for i, l := range lines {
			n++
			label := fmt.Sprintf("%s line %d", filepath.Base(f), i+1)
			if l.Observation["prev_sha256"] != prev {
				problems = append(problems, label+": does not follow the line before it")
			}
			if _, err := VerifyToken(l.Token, l.Observation, keys, rule); err != nil {
				problems = append(problems, label+": "+err.Error())
			}
			prev, _ = Hash(l.Observation)
		}
	}
	return n, problems
}

// SaveJWKS keeps a copy of GitHub's current token keys beside the observations when it changed,
// so tokens stay checkable after GitHub rotates its keys.
func SaveJWKS(repo string) {
	r, err := (&http.Client{Timeout: 30 * time.Second}).Get(GitHubJWKS)
	if err != nil {
		return
	}
	defer r.Body.Close()
	b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil || r.StatusCode != 200 {
		return
	}
	if _, err := ParseJWKS(b); err != nil {
		return
	}
	dir := filepath.Join(repo, "observations", "github-jwks")
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	for _, f := range files {
		if old, err := os.ReadFile(f); err == nil && string(old) == string(b) {
			return
		}
	}
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, time.Now().UTC().Format("2006-01-02T150405Z")+".json"), b, 0o644)
}
