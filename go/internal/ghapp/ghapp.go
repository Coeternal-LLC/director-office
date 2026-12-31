// Package ghapp lets the office act as a GitHub App: it holds the App's private key and mints
// short-lived installation tokens narrowed to particular repositories and permissions.
//
// The App's own permissions are the outer limit GitHub enforces. Ceiling is the limit this code
// enforces before the request. Code writes can affect downstream workflows.
// Check indirect authority, environment protections and credential access separately.
package ghapp

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// Ceiling is every permission a token from the office may carry, with the highest level allowed.
// Not here, so never minted: administration, secrets, environments (which hold secrets),
// repository hooks, custom properties, security events, and all organization and member scopes.
var Ceiling = map[string]string{
	"actions":       "read",
	"checks":        "write",
	"contents":      "write",
	"deployments":   "write",
	"discussions":   "write",
	"issues":        "write",
	"metadata":      "read",
	"packages":      "write",
	"pages":         "write",
	"pull_requests": "write",
	"statuses":      "write",
}

var levels = map[string]int{"read": 1, "write": 2}

var repoName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)

// CheckScope reports why repositories and permissions are not a valid request, or "" if they are.
// Repositories are bare names within the App's organization; permissions are names from Ceiling
// with "read" or "write", no higher than the ceiling allows.
func CheckScope(repos []string, perms map[string]string) string {
	if len(repos) == 0 {
		return "name at least one repository"
	}
	seen := map[string]bool{}
	for _, r := range repos {
		if !repoName.MatchString(r) || r == "." || r == ".." {
			return fmt.Sprintf("repository %q: give the bare name, without the organization", r)
		}
		r = strings.ToLower(r)
		if seen[r] {
			return fmt.Sprintf("repository %q listed twice", r)
		}
		seen[r] = true
	}
	if len(perms) == 0 {
		return "name at least one permission"
	}
	for p, lvl := range perms {
		if seen["director-office"] && lvl == "write" {
			return "Office repository is read-only"
		}
		max, ok := Ceiling[p]
		if !ok {
			return fmt.Sprintf("permission %q is outside what the office will ever mint", p)
		}
		if levels[lvl] == 0 {
			return fmt.Sprintf("permission %q: level must be read or write", p)
		}
		if levels[lvl] > levels[max] {
			return fmt.Sprintf("permission %q: at most %s", p, max)
		}
	}
	return ""
}

// Within reports whether a request (repos, perms) stays inside a grant (grepos, gperms).
func Within(repos []string, perms map[string]string, grepos []string, gperms map[string]string) bool {
	allowed := map[string]bool{}
	for _, r := range grepos {
		allowed[strings.ToLower(r)] = true
	}
	for _, r := range repos {
		if !allowed[strings.ToLower(r)] {
			return false
		}
	}
	for p, lvl := range perms {
		if levels[lvl] == 0 || levels[lvl] > levels[gperms[p]] {
			return false
		}
	}
	return true
}

// App is a GitHub App the office holds the key to, installed on one organization.
type App struct {
	ClientID string // the App's client ID, used as the JWT issuer
	Org      string
	API      string // https://api.github.com
	HTTP     *http.Client
	key      *rsa.PrivateKey
	now      func() time.Time

	mu             sync.Mutex
	installationID int64
}

// ParseKey reads a PEM RSA private key (PKCS#1, as GitHub issues it, or PKCS#8).
func ParseKey(pemKey []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(pemKey)
	if block == nil {
		return nil, errors.New("private key: not PEM")
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	k8, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("private key: neither PKCS#1 nor PKCS#8 RSA")
	}
	rk, ok := k8.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("private key: not RSA")
	}
	return rk, nil
}

// Fingerprint is the key's fingerprint as GitHub shows it on the App's settings page: SHA-256 of
// the public key in DER (PKIX), base64.
func Fingerprint(k *rsa.PrivateKey) string {
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	sum := sha256.Sum256(der)
	return "SHA256:" + base64.StdEncoding.EncodeToString(sum[:])
}

// New makes an App from its client ID and private key.
func New(clientID, org, api string, key *rsa.PrivateKey) (*App, error) {
	if clientID == "" || org == "" || key == nil {
		return nil, errors.New("client ID, organization and key are required")
	}
	if api == "" {
		api = "https://api.github.com"
	}
	return &App{ClientID: clientID, Org: org, API: strings.TrimRight(api, "/"),
		HTTP: &http.Client{Timeout: 30 * time.Second}, key: key, now: time.Now}, nil
}

// KeyFingerprint is the fingerprint of the App's private key.
func (a *App) KeyFingerprint() string { return Fingerprint(a.key) }

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// jwt is the App's own short-lived credential, used only to ask GitHub for installation tokens.
func (a *App) jwt() (string, error) {
	now := a.now()
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"})
	p, _ := json.Marshal(map[string]any{"iat": now.Add(-60 * time.Second).Unix(),
		"exp": now.Add(9 * time.Minute).Unix(), "iss": a.ClientID})
	signing := b64(h) + "." + b64(p)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, a.key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signing + "." + b64(sig), nil
}

func (a *App) call(method, path string, body any, out any) error {
	tok, err := a.jwt()
	if err != nil {
		return err
	}
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, a.API+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	resp, err := a.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		var e struct {
			Message string `json:"message"`
		}
		json.Unmarshal(raw, &e)
		return fmt.Errorf("GitHub %s %s: %d %s", method, path, resp.StatusCode, e.Message)
	}
	return json.Unmarshal(raw, out)
}

func (a *App) installation() (int64, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.installationID != 0 {
		return a.installationID, nil
	}
	var inst struct {
		ID int64 `json:"id"`
	}
	if err := a.call("GET", "/orgs/"+a.Org+"/installation", nil, &inst); err != nil {
		return 0, err
	}
	if inst.ID == 0 {
		return 0, errors.New("GitHub returned no installation ID")
	}
	a.installationID = inst.ID
	return inst.ID, nil
}

// Token is a minted installation token. Value is the secret; everything else may be logged.
type Token struct {
	Value        string
	ExpiresAt    string
	Permissions  map[string]string
	Repositories []string
}

// Mint asks GitHub for an installation token limited to repos and perms, after checking them
// against Ceiling. GitHub tokens last one hour.
func (a *App) Mint(repos []string, perms map[string]string) (Token, error) {
	if why := CheckScope(repos, perms); why != "" {
		return Token{}, errors.New(why)
	}
	id, err := a.installation()
	if err != nil {
		return Token{}, err
	}
	var out struct {
		Token        string            `json:"token"`
		ExpiresAt    string            `json:"expires_at"`
		Permissions  map[string]string `json:"permissions"`
		Repositories []struct {
			Name string `json:"name"`
		} `json:"repositories"`
	}
	body := map[string]any{"repositories": repos, "permissions": perms}
	if err := a.call("POST", fmt.Sprintf("/app/installations/%d/access_tokens", id), body, &out); err != nil {
		return Token{}, err
	}
	if out.Token == "" {
		return Token{}, errors.New("GitHub returned no token")
	}
	// GitHub never widens a request, but check: a token wider than asked is not handed out.
	for p, lvl := range out.Permissions {
		if want, ok := perms[p]; !ok || levels[lvl] == 0 || levels[lvl] > levels[want] {
			if !(p == "metadata" && lvl == "read") { // GitHub adds metadata: read to every token
				return Token{}, fmt.Errorf("GitHub returned permission %s=%s, wider than asked", p, lvl)
			}
		}
	}
	t := Token{Value: out.Token, ExpiresAt: out.ExpiresAt, Permissions: out.Permissions}
	for _, r := range out.Repositories {
		t.Repositories = append(t.Repositories, r.Name)
	}
	sort.Strings(t.Repositories)
	want := slices.Clone(repos)
	sort.Strings(want)
	if !slices.Equal(t.Repositories, want) {
		return Token{}, errors.New("GitHub repository selection mismatch")
	}
	return t, nil
}
