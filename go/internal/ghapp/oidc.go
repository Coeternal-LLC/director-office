package ghapp

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

// GitHub Actions can give a job a signed identity token (OIDC) naming its repository, workflow,
// branch and environment. The office accepts one in place of a caller token, so a workflow can
// ask for a GitHub token without any secret stored in GitHub.

// ActionsIssuer is GitHub Actions' OIDC issuer.
const ActionsIssuer = "https://token.actions.githubusercontent.com"

// Rule names a requester and the job claims that identify it. Every non-empty field must match
// the token's claim exactly.
type Rule struct {
	Name        string `json:"name"`
	Repository  string `json:"repository"`
	WorkflowRef string `json:"workflow_ref"`
	Ref         string `json:"ref"`
	Environment string `json:"environment"`
}

// Verifier checks Actions OIDC tokens against the issuer's published keys.
type Verifier struct {
	Issuer   string
	Audience string
	Rules    []Rule
	HTTP     *http.Client
	now      func() time.Time

	mu      sync.Mutex
	keys    map[string]*rsa.PublicKey
	fetched time.Time
	attempt time.Time
}

// NewVerifier makes a Verifier for GitHub Actions tokens with this audience.
func NewVerifier(audience string, rules []Rule) (*Verifier, error) {
	if audience == "" {
		return nil, errors.New("audience is required")
	}
	for _, r := range rules {
		if r.Name == "" || r.Repository == "" || (r.WorkflowRef == "" && r.Ref == "") {
			return nil, fmt.Errorf("rule %q: needs a name, a repository, and a workflow_ref or ref", r.Name)
		}
	}
	return &Verifier{Issuer: ActionsIssuer, Audience: audience, Rules: rules,
		HTTP: &http.Client{Timeout: 15 * time.Second}, now: time.Now}, nil
}

func (v *Verifier) key(kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if k, ok := v.keys[kid]; ok && v.now().Sub(v.fetched) < time.Hour {
		return k, nil
	}
	if v.now().Sub(v.attempt) < time.Minute {
		return nil, fmt.Errorf("unknown key id %q", kid)
	}
	v.attempt = v.now()
	resp, err := v.HTTP.Get(strings.TrimRight(v.Issuer, "/") + "/.well-known/jwks")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var set struct {
		Keys []struct {
			Kty, Kid, N, E string
		} `json:"keys"`
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil || resp.StatusCode != http.StatusOK || len(data) > 1<<20 {
		return nil, errors.New("issuer keys unavailable")
	}
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, fmt.Errorf("issuer keys: %w", err)
	}
	keys := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "RSA" {
			continue
		}
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil {
			continue
		}
		if k.Kid == "" || keys[k.Kid] != nil {
			return nil, errors.New("ambiguous issuer key")
		}
		keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	}
	if len(keys) == 0 {
		return nil, errors.New("empty issuer keys")
	}
	v.keys, v.fetched = keys, v.now()
	if k, ok := keys[kid]; ok {
		return k, nil
	}
	return nil, fmt.Errorf("unknown key id %q", kid)
}

// Verify checks a token's signature, issuer, audience and times, and returns the name of the
// first rule its claims match.
func (v *Verifier) Verify(raw string) (string, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return "", errors.New("not a JWT")
	}
	hb, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	pb, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	sig, err3 := base64.RawURLEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return "", errors.New("malformed JWT")
	}
	var h struct{ Alg, Kid string }
	if json.Unmarshal(hb, &h) != nil || h.Alg != "RS256" {
		return "", errors.New("JWT must be RS256")
	}
	k, err := v.key(h.Kid)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(k, crypto.SHA256, sum[:], sig); err != nil {
		return "", errors.New("bad signature")
	}
	var c map[string]any
	if err := json.Unmarshal(pb, &c); err != nil {
		return "", errors.New("malformed claims")
	}
	str := func(k string) string { s, _ := c[k].(string); return s }
	if str("iss") != v.Issuer {
		return "", errors.New("wrong issuer")
	}
	audOK := str("aud") == v.Audience
	if list, ok := c["aud"].([]any); ok {
		for _, a := range list {
			if a == v.Audience {
				audOK = true
			}
		}
	}
	if !audOK {
		return "", errors.New("wrong audience")
	}
	now := v.now().Unix()
	exp, _ := c["exp"].(float64)
	nbf, _ := c["nbf"].(float64)
	if exp == 0 || float64(now) > exp+30 {
		return "", errors.New("expired")
	}
	if nbf != 0 && float64(now) < nbf-30 {
		return "", errors.New("not yet valid")
	}
	for _, r := range v.Rules {
		if r.Repository != str("repository") {
			continue
		}
		if (r.WorkflowRef == "" || r.WorkflowRef == str("workflow_ref")) && (r.Ref == "" || r.Ref == str("ref")) &&
			(r.Environment == "" || r.Environment == str("environment")) {
			return r.Name, nil
		}
	}
	return "", errors.New("no requester rule matches this job")
}
