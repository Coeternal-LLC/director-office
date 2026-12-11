package main

// GitHub tokens: routes and setup. The rules are in internal/office/github.go.

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/internal/config"
	"github.com/Coeternal-LLC/director-office/internal/ghapp"
	"github.com/Coeternal-LLC/director-office/internal/office"
)

func (s *server) setUpGitHub(cfg config.Config) {
	if cfg.GitHubAppClientID == "" || cfg.GitHubAppKey == "" {
		s.githubErr = "GITHUB_APP_CLIENT_ID or GITHUB_APP_PRIVATE_KEY not set"
		return
	}
	app, err := ghapp.New(cfg.GitHubAppClientID, cfg.GitHubAppOrg, cfg.GitHubAPI, []byte(cfg.GitHubAppKey))
	if err != nil {
		s.githubErr = "GitHub App: " + err.Error()
		log.Print(s.githubErr)
		return
	}
	names := callerNames(cfg.Callers)
	if len(cfg.GitHubOIDC) > 0 {
		var rules []ghapp.Rule
		for _, r := range cfg.GitHubOIDC {
			rules = append(rules, ghapp.Rule(r))
			names = append(names, r.Name)
		}
		if s.oidc, err = ghapp.NewVerifier(cfg.GitHubOIDCAud, rules); err != nil {
			s.githubErr = "GitHub OIDC: " + err.Error()
			log.Print(s.githubErr)
			return
		}
	}
	s.office.GitHub, s.office.GitHubNames = app, names
}

func (s *server) githubInfo() map[string]any {
	if s.office.GitHub == nil {
		return map[string]any{"on": false, "why": s.githubErr}
	}
	var rules any
	if s.oidc != nil {
		rules = s.oidc.Rules
	}
	return map[string]any{"on": true, "app_client_id": s.office.GitHub.ClientID, "organization": s.office.GitHub.Org,
		"requesters": s.office.GitHubRequesters(), "actions_jobs": rules, "ceiling": ghapp.Ceiling,
		"max_grant_days": office.MaxGrantDays, "max_tokens_per_day": office.MaxTokensPerDay}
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
		log.Printf("GitHub OIDC refused: %v", err)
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
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<16))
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
		writeJSON(w, http.StatusInternalServerError, map[string]any{"detail": err.Error()})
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
		writeJSON(w, http.StatusBadGateway, map[string]any{"detail": err.Error()})
	default:
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, map[string]any{"token": tok.Value, "expires_at": tok.ExpiresAt,
			"repositories": tok.Repositories, "permissions": tok.Permissions, "result_seq": result["seq"]})
	}
}
