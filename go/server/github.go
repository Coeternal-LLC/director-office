package server

// GitHub tokens: routes and setup. The rules are in go/internal/office/github.go and github_app.go.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/config"
	"github.com/Coeternal-LLC/director-office/go/internal/dstack"
	"github.com/Coeternal-LLC/director-office/go/internal/ghapp"
	"github.com/Coeternal-LLC/director-office/go/internal/office"
)

const githubSealDomain = "coeternal/github-app/seal/v1"

// setupStates are the manifest flow's state values handed out in the last hour.
type setupStates struct {
	mu sync.Mutex
	m  map[string]time.Time
}

func (s *setupStates) issue() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]time.Time{}
	}
	for k, t := range s.m {
		if time.Since(t) > time.Hour {
			delete(s.m, k)
		}
	}
	b := make([]byte, 16)
	rand.Read(b)
	st := hex.EncodeToString(b)
	s.m[st] = time.Now()
	return st
}

func (s *setupStates) take(st string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.m[st]
	delete(s.m, st)
	return ok && time.Since(t) <= time.Hour
}

func (s *server) setUpGitHub(cfg config.Config, dc *dstack.Client) {
	setup := office.GitHubSetup{Org: cfg.GitHubAppOrg, API: cfg.GitHubAPI, Name: cfg.GitHubAppName,
		OfficeURL: cfg.OfficeURL, HeldPath: filepath.Join(cfg.DataDir, "github-app.json")}
	if dc.Available() && s.startupErr == "" {
		seal, err := dc.GetKey(githubSealDomain, "ed25519")
		if err != nil {
			s.githubErr = "GitHub key seal unavailable from TEE"
		} else {
			s.office.Guard.AddBytes(seal)
			setup.Seal = seal
		}
	}
	s.office.GitHubSetup = setup
	names := callerNames(cfg.Callers)
	if len(cfg.GitHubOIDC) > 0 {
		var rules []ghapp.Rule
		for _, r := range cfg.GitHubOIDC {
			rules = append(rules, ghapp.Rule(r))
			names = append(names, r.Name)
		}
		v, err := ghapp.NewVerifier(cfg.GitHubOIDCAud, rules)
		if err != nil {
			s.githubErr = "GitHub OIDC failed"
			log.Print(s.githubErr)
		} else {
			s.oidc = v
		}
	}
	s.office.GitHubNames = names
	held, err := s.office.LoadGitHubApp()
	switch {
	case err != nil:
		s.githubErr = "GitHub App failed"
		log.Print(s.githubErr)
	case held == nil && s.githubErr == "":
		s.githubErr = "the office holds no GitHub App yet; create one at /github/app/setup"
	}
	s.githubHeld = held
}

func (s *server) githubInfo() map[string]any {
	out := map[string]any{"on": s.office.GitHub != nil, "why": nilIfEmpty(s.githubErr),
		"organization": s.office.GitHubSetup.Org, "requesters": s.office.GitHubRequesters(), "ceiling": ghapp.Ceiling,
		"max_grant_days": office.MaxGrantDays, "max_tokens_per_day": office.MaxTokensPerDay}
	if s.oidc != nil {
		out["actions_jobs"] = s.oidc.Rules
	}
	if h := s.githubHeld; h != nil {
		out["app"] = map[string]any{"app_id": h.AppID, "slug": h.Slug, "client_id": h.ClientID, "owner": h.Owner,
			"key_fingerprint": h.Fingerprint, "created_seq": h.CreatedSeq}
	}
	return out
}

const pageStyle = `<style>body{font:16px/1.5 system-ui,sans-serif;max-width:40rem;margin:3rem auto;padding:0 1rem}code{word-break:break-all}button{font-size:1rem;padding:.5rem 1rem}</style>`

func page(w http.ResponseWriter, status int, title, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(status)
	fmt.Fprintf(w, "<!doctype html><meta charset=utf-8><title>%s</title>%s<h1>%s</h1>%s", html.EscapeString(title), pageStyle, html.EscapeString(title), body)
}

// githubAppSetup serves the button that asks GitHub to create the office's App.
func (s *server) githubAppSetup(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authenticate(r.Header.Get("Authorization")); !ok {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	set := s.office.GitHubSetup
	switch {
	case s.githubHeld != nil:
		s.githubAppStatus(w, nil)
		return
	case set.Seal == nil:
		page(w, http.StatusServiceUnavailable, "GitHub App", "<p>This office is not running in a TEE, so it will not take a key it cannot seal.</p>")
		return
	case set.OfficeURL == "":
		page(w, http.StatusServiceUnavailable, "GitHub App", "<p>OFFICE_URL is not set, so GitHub would have nowhere to send the code back.</p>")
		return
	}
	m, _ := json.Marshal(ghapp.Manifest(set.Name, set.OfficeURL))
	action := fmt.Sprintf("https://github.com/organizations/%s/settings/apps/new?state=%s", set.Org, s.states.issue())
	page(w, http.StatusOK, "Create the office's GitHub App", fmt.Sprintf(`<p>This asks GitHub to create the App <b>%s</b> on <b>%s</b>. After you approve it, GitHub sends your browser back here with a one-time code, and the office trades that code for the App's private key directly. You never see the key.</p>
<p>The App can do everything but administration; the office mints tokens only within its ceiling and the Director's grants.</p>
<form action="%s" method="post"><input type="hidden" name="manifest" value="%s"><button>Create on GitHub</button></form>
<details><summary>Manifest</summary><pre>%s</pre></details>`,
		html.EscapeString(set.Name), html.EscapeString(set.Org), html.EscapeString(action), html.EscapeString(string(m)), html.EscapeString(string(m))))
}

// githubAppCallback is where GitHub sends the browser with the manifest code.
func (s *server) githubAppCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if !s.states.take(q.Get("state")) {
		page(w, http.StatusBadRequest, "GitHub App", "<p>This link is stale or was not started from this office's setup page. Start again at <a href=\"/github/app/setup\">/github/app/setup</a>.</p>")
		return
	}
	result, held, refused, err := s.office.AdoptGitHubApp(q.Get("code"))
	switch {
	case refused != "":
		page(w, http.StatusConflict, "GitHub App not taken", "<p>"+html.EscapeString(refused)+"</p>")
	case err != nil:
		page(w, http.StatusInternalServerError, "GitHub App", "<p>Setup unconfirmed. Check the record and installation before retrying.</p>")
	default:
		s.githubHeld, s.githubErr = held, ""
		s.githubAppStatus(w, result)
	}
}

// githubAppStatus shows the App the office holds and how to check its key.
func (s *server) githubAppStatus(w http.ResponseWriter, result map[string]any) {
	h := s.githubHeld
	if h == nil {
		page(w, http.StatusNotFound, "GitHub App", "<p>The office holds no GitHub App yet. <a href=\"/github/app/setup\">Create one</a>.</p>")
		return
	}
	first := ""
	if result != nil {
		first = fmt.Sprintf("<p><b>Created and logged at seq %v.</b> Next, install it: <a href=\"https://github.com/apps/%s/installations/new\">install %s</a>.</p>", result["seq"], html.EscapeString(h.Slug), html.EscapeString(h.Slug))
	}
	page(w, http.StatusOK, "The office's GitHub App", fmt.Sprintf(`%s<p><b>%s</b> (App ID %d, client ID <code>%s</code>) on %s, created at log seq %d.</p>
<p>Key fingerprint: <code>%s</code></p>
<p>The private key went from GitHub to this office only and is sealed inside its TEE. The App's <a href="https://github.com/organizations/%s/settings/apps/%s">settings page</a> lists every key it has. Any fingerprint there other than this one is a key the office did not make.</p>`,
		first, html.EscapeString(h.Slug), h.AppID, html.EscapeString(h.ClientID), html.EscapeString(h.Owner), h.CreatedSeq,
		html.EscapeString(h.Fingerprint), html.EscapeString(h.Owner), html.EscapeString(h.Slug)))
}

// requester names who is asking: a caller by bearer token, or an Actions job by its OIDC token.
func (s *server) requester(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	if name, ok := s.authenticate(h); ok {
		return name, true
	}
	if s.oidc == nil {
		return "", false
	}
	tok, found := strings.CutPrefix(h, "Bearer ")
	if !found || strings.Count(tok, ".") != 2 {
		return "", false
	}
	name, err := s.oidc.Verify(strings.TrimSpace(tok))
	if err != nil {
		log.Print("GitHub OIDC refused")
		return "", false
	}
	return name, true
}

// githubGrants: GET lists the grants in force.
func (s *server) githubGrants(w http.ResponseWriter, _ *http.Request) {
	grants := office.Grants(s.office.Store.All(), time.Now())
	if grants == nil {
		grants = []office.Grant{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"github": s.githubInfo(), "grants": grants})
}

func readJSON(r *http.Request, v any) error {
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, 1<<16))
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

// proposeGrant: POST /github/grants {requester, repositories, permissions, until, per_day, purpose}
// by a caller. The Director decides; the answer is its decision.
func (s *server) proposeGrant(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(r.Header.Get("Authorization"))
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"detail": "bad token"})
		return
	}
	if s.startupErr != "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"detail": s.startupErr})
		return
	}
	var g office.Grant
	if err := readJSON(r, &g); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": err.Error()})
		return
	}
	g.Seq = 0
	intent, result, refused, err := s.office.ProposeGrant(caller, g)
	s.decisionReply(w, intent, result, refused, err)
}

// revokeGrant: POST /github/grants/revoke {grant_seq, reason} by a caller.
func (s *server) revokeGrant(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(r.Header.Get("Authorization"))
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"detail": "bad token"})
		return
	}
	var body struct {
		GrantSeq int    `json:"grant_seq"`
		Reason   string `json:"reason"`
	}
	if err := readJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": err.Error()})
		return
	}
	intent, result, refused, err := s.office.ProposeRevoke(caller, body.GrantSeq, body.Reason)
	s.decisionReply(w, intent, result, refused, err)
}

func (s *server) decisionReply(w http.ResponseWriter, intent, result map[string]any, refused string, err error) {
	switch {
	case refused != "":
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"detail": refused})
	case err != nil:
		writeJSON(w, http.StatusInternalServerError, map[string]any{"detail": "operation unconfirmed, check the record before retrying"})
	default:
		out, _ := result["output"].(map[string]any)
		writeJSON(w, http.StatusOK, map[string]any{"intent_seq": intent["seq"], "result_seq": result["seq"],
			"outcome": result["outcome"], "decision": office.Decision(result), "reasons": out["content"]})
	}
}

// issueToken: POST /github/token {grant_seq, repositories?, permissions?} by the grant's requester.
func (s *server) issueToken(w http.ResponseWriter, r *http.Request) {
	name, ok := s.requester(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"detail": "bad token"})
		return
	}
	if s.startupErr != "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"detail": s.startupErr})
		return
	}
	var body struct {
		GrantSeq     int               `json:"grant_seq"`
		Repositories []string          `json:"repositories"`
		Permissions  map[string]string `json:"permissions"`
	}
	if err := readJSON(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": err.Error()})
		return
	}
	tok, result, refused, err := s.office.IssueToken(name, body.GrantSeq, body.Repositories, body.Permissions)
	switch {
	case refused != "":
		writeJSON(w, http.StatusForbidden, map[string]any{"detail": refused})
	case err != nil:
		writeJSON(w, http.StatusBadGateway, map[string]any{"detail": "provider outcome unconfirmed"})
	default:
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, map[string]any{"token": tok.Value, "expires_at": tok.ExpiresAt,
			"repositories": tok.Repositories, "permissions": tok.Permissions, "result_seq": result["seq"]})
	}
}
