package ghapp

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
)

// The App is created by GitHub's manifest flow so that its private key goes only to the office:
// a person clicks a button the office serves, approves the App on GitHub, and GitHub sends the
// browser back to the office with a one-time code. The office trades that code for the App's
// credentials, private key included, in a call only it makes, and keeps the key sealed with a
// key derived inside its TEE. The person sees the code, never the key. A code works once, so if
// anyone else had traded it first, the office's trade fails and says so.

// Manifest is the App the office asks GitHub to create: private, no webhook, the permissions in
// Ceiling, installable only on the organization that creates it.
func Manifest(name, officeURL string) map[string]any {
	perms := map[string]any{}
	for p, lvl := range Ceiling {
		perms[p] = lvl
	}
	base := strings.TrimRight(officeURL, "/")
	return map[string]any{
		"name":                name,
		"url":                 base + "/github/app",
		"description":         "Held by the Coeternal director office, which issues short-lived, narrowly scoped tokens under Director-approved grants. Its private key was created for the office and has been held only by it.",
		"hook_attributes":     map[string]any{"url": base + "/github/app/webhook", "active": false},
		"redirect_url":        base + "/github/app/callback",
		"public":              false,
		"default_permissions": perms,
		"default_events":      []any{},
	}
}

// Conversion is what GitHub returns for a manifest code. PEM, ClientSecret and WebhookSecret are
// secrets; the rest may be logged.
type Conversion struct {
	ID            int64  `json:"id"`
	Slug          string `json:"slug"`
	Name          string `json:"name"`
	ClientID      string `json:"client_id"`
	HTMLURL       string `json:"html_url"`
	PEM           string `json:"pem"`
	ClientSecret  string `json:"client_secret"`
	WebhookSecret string `json:"webhook_secret"`
	Owner         struct {
		Login string `json:"login"`
		Type  string `json:"type"`
	} `json:"owner"`
	Permissions map[string]string `json:"permissions"`
}

var codeRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,100}$`)

// Convert trades a manifest code for the App's credentials.
func Convert(client *http.Client, api, code string) (Conversion, error) {
	var c Conversion
	if !codeRE.MatchString(code) {
		return c, errors.New("malformed code")
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	req, _ := http.NewRequest("POST", strings.TrimRight(api, "/")+"/app-manifests/"+code+"/conversions", bytes.NewReader(nil))
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	resp, err := client.Do(req)
	if err != nil {
		return c, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		var e struct {
			Message string `json:"message"`
		}
		json.Unmarshal(raw, &e)
		return c, fmt.Errorf("GitHub refused the code: %d %s (a code works once and lasts an hour)", resp.StatusCode, e.Message)
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return c, err
	}
	if c.ID == 0 || c.ClientID == "" || c.PEM == "" {
		return c, errors.New("GitHub's answer lacks the App's ID, client ID or key")
	}
	return c, nil
}

// CheckConversion reports why a converted App is not one the office should hold, or "".
func CheckConversion(c Conversion, org string) string {
	if !strings.EqualFold(c.Owner.Login, org) || c.Owner.Type != "Organization" {
		return fmt.Sprintf("the App belongs to %s (%s), not the organization %s", c.Owner.Login, c.Owner.Type, org)
	}
	var wider []string
	for p, lvl := range c.Permissions {
		max, ok := Ceiling[p]
		if !ok || levels[lvl] > levels[max] {
			wider = append(wider, p+"="+lvl)
		}
	}
	if len(wider) > 0 {
		sort.Strings(wider)
		return fmt.Sprintf("the App has permissions beyond the ceiling: %v", wider)
	}
	return ""
}

// Held is what the office keeps about its App on disk. Key is the private key's PEM sealed with
// AES-256-GCM under a key derived inside the TEE.
type Held struct {
	AppID       int64  `json:"app_id"`
	Slug        string `json:"slug"`
	ClientID    string `json:"client_id"`
	Owner       string `json:"owner"`
	Fingerprint string `json:"key_fingerprint"`
	CreatedSeq  int    `json:"created_seq"`
	Nonce       []byte `json:"nonce"`
	Sealed      []byte `json:"sealed_key"`
}

func gcm(sealKey []byte) (cipher.AEAD, error) {
	if len(sealKey) != 32 {
		return nil, errors.New("seal key must be 32 bytes")
	}
	k := sha256.Sum256(append([]byte("coeternal/github-app/seal/v1\x00"), sealKey...))
	block, err := aes.NewCipher(k[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (h *Held) aad() []byte {
	return []byte(fmt.Sprintf("%d|%s|%s|%s", h.AppID, h.ClientID, h.Owner, h.Fingerprint))
}

// Seal stores pemKey in h under sealKey.
func (h *Held) Seal(sealKey, pemKey []byte) error {
	g, err := gcm(sealKey)
	if err != nil {
		return err
	}
	h.Nonce = make([]byte, g.NonceSize())
	if _, err := rand.Read(h.Nonce); err != nil {
		return err
	}
	h.Sealed = g.Seal(nil, h.Nonce, pemKey, h.aad())
	return nil
}

// Open returns the App's private key PEM.
func (h *Held) Open(sealKey []byte) ([]byte, error) {
	g, err := gcm(sealKey)
	if err != nil {
		return nil, err
	}
	return g.Open(nil, h.Nonce, h.Sealed, h.aad())
}
