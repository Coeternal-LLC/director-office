package office

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/ghapp"
)

// GitHubSetup is how the office creates and keeps its GitHub App (see ghapp/manifest.go).
type GitHubSetup struct {
	Org       string
	API       string
	Name      string // the App's name, asked of GitHub in the manifest
	OfficeURL string // the office's public base URL, for the manifest's callback
	HeldPath  string // where the sealed key is kept
	Seal      []byte // 32 bytes derived inside the TEE; nil outside one
	HTTP      *http.Client
}

const AppAction = "created the office's GitHub App"

// LoadGitHubApp opens the sealed App, if the office already holds one.
func (o *Office) LoadGitHubApp() (*ghapp.Held, error) {
	s := o.GitHubSetup
	raw, err := os.ReadFile(s.HeldPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var h ghapp.Held
	if err := json.Unmarshal(raw, &h); err != nil {
		return nil, err
	}
	if s.Seal == nil {
		return &h, errors.New("not in a TEE, so the sealed key cannot be opened")
	}
	pemKey, err := h.Open(s.Seal)
	if err != nil {
		return &h, fmt.Errorf("opening the sealed key: %w", err)
	}
	o.Guard.Add(string(pemKey))
	key, err := ghapp.ParseKey(pemKey)
	if err != nil {
		return &h, err
	}
	app, err := ghapp.New(h.ClientID, s.Org, s.API, key)
	if err != nil {
		return &h, err
	}
	o.GitHub = app
	return &h, nil
}

// AdoptGitHubApp trades a manifest code for the App's credentials, checks the App, logs its
// creation (with the key's fingerprint, never the key), and seals the key. It refuses when the
// office already holds an App, so a second App can only replace the first by a deliberate change
// to the office's code or data.
func (o *Office) AdoptGitHubApp(code string) (entry.Entry, *ghapp.Held, string, error) {
	s := o.GitHubSetup
	if s.Seal == nil {
		return nil, nil, "not in a TEE: the office will not take a key it cannot seal", nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, err := os.Stat(s.HeldPath); err == nil || o.GitHub != nil {
		return nil, nil, "the office already holds a GitHub App", nil
	}
	common := map[string]any{"operation": "create", "action": AppAction, "role": "service",
		"system": "GitHub (" + s.Org + ")", "via": hostOf(s.API)}
	with := func(extra map[string]any) map[string]any {
		m := map[string]any{}
		for k, v := range common {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	manifest := ghapp.Manifest(s.Name, s.OfficeURL)
	intent, err := o.appendEntry(with(map[string]any{"kind": "intent", "outcome": "pending",
		"input": map[string]any{"organization": s.Org, "manifest": manifest}}))
	if err != nil {
		return nil, nil, "", err
	}
	iseq, _ := entry.Int(intent["seq"])
	fail := func(why string) (entry.Entry, *ghapp.Held, string, error) {
		res, err := o.appendEntry(with(map[string]any{"kind": "result", "outcome": "failure",
			"refers_to": map[string]any{"seq": iseq, "relation": "completes"}, "output": map[string]any{"error": why}}))
		return res, nil, why, err
	}
	c, err := ghapp.Convert(s.HTTP, s.API, code)
	if err != nil {
		return fail(err.Error())
	}
	o.Guard.Add(c.PEM, c.ClientSecret, c.WebhookSecret)
	if why := ghapp.CheckConversion(c, s.Org); why != "" {
		return fail(why + "; its key was not kept")
	}
	key, err := ghapp.ParseKey([]byte(c.PEM))
	if err != nil {
		return fail(err.Error())
	}
	app, err := ghapp.New(c.ClientID, s.Org, s.API, key)
	if err != nil {
		return fail(err.Error())
	}
	h := &ghapp.Held{AppID: c.ID, Slug: c.Slug, ClientID: c.ClientID, Owner: c.Owner.Login,
		Fingerprint: ghapp.Fingerprint(key)}
	perms := map[string]any{}
	for k, v := range c.Permissions {
		perms[k] = v
	}
	result, err := o.appendEntry(with(map[string]any{"kind": "result", "outcome": "success",
		"refers_to": map[string]any{"seq": iseq, "relation": "completes"},
		"reference": fmt.Sprintf("GitHub App %d", c.ID),
		"output": map[string]any{"app_id": c.ID, "slug": c.Slug, "client_id": c.ClientID, "owner": c.Owner.Login,
			"html_url": c.HTMLURL, "permissions": perms, "key_fingerprint": h.Fingerprint,
			"note": "The private key went from GitHub to the office only, and is sealed inside the TEE. GitHub lists every key the App has on its settings page; a fingerprint there other than this one is a key the office did not make."}}))
	if err != nil {
		return nil, nil, "", err
	}
	h.CreatedSeq, _ = entry.Int(result["seq"])
	if err := h.Seal(s.Seal, []byte(c.PEM)); err != nil {
		return result, nil, "", err
	}
	b, _ := json.MarshalIndent(h, "", "  ")
	if err := os.MkdirAll(filepath.Dir(s.HeldPath), 0o700); err != nil {
		return result, nil, "", err
	}
	if err := os.WriteFile(s.HeldPath, b, 0o600); err != nil {
		return result, nil, "", fmt.Errorf("the App was created and logged, but its sealed key could not be written: %w", err)
	}
	o.GitHub = app
	return result, h, "", nil
}
