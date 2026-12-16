// Command director-office is the always-on service that houses Coeternal's Director: it receives
// requests, calls the Director model, and writes the company log.
//
//	POST /decide         bearer token of a named caller; {"question": "...", "context": {...}}
//	POST /anchor         bearer token of a named caller; anchor log heads now if they changed
//	POST /manager/task   bearer token of a named caller; {"task": "...", "context": {...}} for the manager
//	POST /review         bearer token of a named caller; the Director retains or replaces the manager
//	POST /audit          bearer token of a named caller; reconciliation checks, and the auditor's findings
//	POST /collect        bearer token of a named caller; record what the vendors' APIs show now
//	GET  /health         liveness and entry count
//	GET  /identity       TEE app identity and the company log signing keys
//	GET  /entries        the log as JSONL; ?from=<seq>&limit=<n>
//	GET  /entries/latest the newest entry
//	GET  /private        seqs that have a private file; GET /private/<seq> the file (encrypted)
//
// The office never pushes anywhere. The public company-log repo is a mirror that pulls from
// /entries and checks every entry before committing it.
package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/collect"
	"github.com/Coeternal-LLC/director-office/go/internal/config"
	"github.com/Coeternal-LLC/director-office/go/internal/dstack"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	"github.com/Coeternal-LLC/director-office/go/internal/ghapp"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/model"
	"github.com/Coeternal-LLC/director-office/go/internal/office"
	"github.com/Coeternal-LLC/director-office/go/internal/private"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
	"github.com/Coeternal-LLC/director-office/go/internal/store"
	"github.com/Coeternal-LLC/director-office/go/internal/tools"
)

// Key derivation domain for the Ed25519 entry signing key. Changing it changes the key.
const entrySigningDomain = "coeternal/company/entry-signing/v1"

type server struct {
	cfg        config.Config
	office     *office.Office
	model      *model.Client
	app        map[string]any
	keys       []signing.Key
	startupErr string // set when the office cannot sign inside a TEE; /decide is refused
	attestErr  string
	anchorErr  string
	managerErr string
	privateErr string // why entries' private files are not being written
	sources    []collect.Source
	auditorOff string // why there is no auditor model
	// toolsetsOff: toolset name -> why it is off
	toolsetsOff map[string]string
	oidc        *ghapp.Verifier // nil: Actions jobs cannot ask for GitHub tokens
	githubErr   string          // why GitHub tokens are off
	githubHeld  *ghapp.Held     // the office's GitHub App, nil until created
	states      setupStates     // manifest flow state values
	// tsKeys derives toolsets' own keys in the TEE; nil without one
	tsKeys tools.KeyFunc
	// tsAccounts: accounts the toolsets hold, for the startup attestation
	tsAccounts []any
	shop       *office.Shop // nil: the shop is off (shopOff says why)
	shopOff    string
	walletOff  string // why the shop sells no printed products (wallet.go)
	// cards: card payments through Stripe (cards.go); nil when off, with why in cardsOff
	cards       *office.Cards
	cardsOff    string
	cardsSecret string
}

func appInfo(dc *dstack.Client) map[string]any {
	if !dc.Available() {
		return map[string]any{"in_tee": false}
	}
	info, err := dc.Info()
	if err != nil {
		return map[string]any{"in_tee": true, "error": err.Error()}
	}
	out := map[string]any{"in_tee": true}
	for _, k := range []string{"app_id", "instance_id", "app_name", "compose_hash", "device_id", "key_provider_info", "os_image_hash"} {
		if v, ok := info[k]; ok {
			out[k] = v
		}
	}
	return out
}

// evidence is what the startup attestation records: the signing keys, any accounts the office
// holds, the app identity, and a TEE attestation whose report data binds the keys and accounts to
// this measured workload. Report data is sha256 of the canonical signing key list, or, when the
// office holds accounts, sha256 of the canonical {"accounts": [...], "signing_keys": [...]}.
func evidence(dc *dstack.Client, keys []signing.Key, accounts []any, app map[string]any) map[string]any {
	out := map[string]any{"signing_keys": keys, "app": app, "quote": nil, "quote_report_data": nil}
	var bound any = keys
	if len(accounts) > 0 {
		out["accounts"] = accounts
		bound = map[string]any{"accounts": accounts, "signing_keys": keys}
	}
	if !dc.Available() || len(keys) == 0 {
		return out
	}
	canon, err := jcs.Marshal(bound)
	if err != nil {
		out["quote_error"] = err.Error()
		return out
	}
	rd := sha256.Sum256(canon)
	out["quote_report_data"] = hex.EncodeToString(rd[:])
	q, err := dc.Attest(rd[:])
	if err != nil {
		out["quote_error"] = err.Error()
		return out
	}
	out["quote"], out["quote_format"] = q, "dstack.attest.v1"
	return out
}

func newServer(cfg config.Config) (*server, error) {
	st, err := store.Open(cfg.DataDir)
	if err != nil {
		return nil, fmt.Errorf("opening company log: %w", err)
	}
	dc := dstack.New(cfg.DstackSocket)
	s := &server{cfg: cfg, model: directorModel(cfg), app: appInfo(dc)}
	// The office's own secrets never enter an entry or a private file.
	guard := &private.Guard{}
	guard.AddEnv(os.Environ())
	var signer *signing.Signer
	if dc.Available() {
		signer, err = func() (*signing.Signer, error) {
			seed, err := dc.GetKey(entrySigningDomain, "ed25519")
			if err != nil {
				return nil, err
			}
			guard.AddBytes(seed)
			slhPath := filepath.Join(cfg.DataDir, "keys", signing.SLHDSA+".sk")
			slh, err := signing.LoadOrCreateSLHKey(slhPath)
			if err != nil {
				return nil, err
			}
			if b, err := os.ReadFile(slhPath); err == nil {
				guard.AddBytes(b)
			}
			return signing.NewSigner(seed, slh)
		}()
		if err != nil {
			s.startupErr = "cannot set up entry signing in the TEE: " + err.Error()
			log.Print(s.startupErr)
		}
	}
	if signer != nil {
		s.keys = signer.PublicKeys()
	}
	s.office = &office.Office{CharterPath: cfg.CharterPath, Model: s.model, Store: st, Signer: signer, Guard: guard,
		Service: map[string]any{"version": cfg.ServiceVersion, "app_id": s.app["app_id"], "compose_hash": s.app["compose_hash"]}}
	if rs, names, err := private.LoadRecipients(cfg.RecipientsPath); err != nil {
		s.privateErr = "private files off, so withheld values are not kept: " + err.Error()
		log.Print(s.privateErr)
	} else {
		s.office.Private = &office.PrivateFiles{Dir: filepath.Join(cfg.DataDir, "private"), Recipients: rs, Names: names}
	}
	if dc.Available() {
		s.tsKeys = dc.GetKey
	}
	s.setUpManager(cfg, os.Getenv)
	// The auditor model is an operating parameter, chosen by the Director; the office holds only
	// the endpoint and its key.
	var newAuditor func(string) office.Model
	if cfg.AuditorAPIKey == "" {
		s.auditorOff = "AUDITOR_API_KEY is not set: audits log the office's checks only"
	} else {
		s.auditorOff = "the auditor model is set in the operating parameters (audit.model)"
		newAuditor = func(id string) office.Model {
			return model.NewEndpoint(model.Endpoint{BaseURL: cfg.AuditorBaseURL, APIKey: cfg.AuditorAPIKey,
				Model: id, Params: cfg.AuditorParams, Timeout: cfg.ModelTimeout}, nil)
		}
	}
	s.office.AuditSetup = office.AuditFromParameters(newAuditor)
	s.setUpGitHub(cfg, dc)
	s.sources = collectSources(cfg, os.Getenv, s.office, s.app["app_id"])
	if s.cards, s.cardsSecret, s.cardsOff = newCards(s.office, os.Getenv); s.cards == nil {
		log.Printf("cards: off: %s", s.cardsOff)
	} else if s.cards.Printer != nil {
		go func() { // print orders a stop left unplaced
			if n, err := s.cards.PrintPending(); n > 0 || err != nil {
				log.Printf("cards: placed %d pending print orders: %v", n, err)
			}
		}()
	}
	accounts := append([]any{}, s.tsAccounts...)
	if dc.Available() && s.startupErr == "" && !cfg.AnchorOff {
		if a, err := newAnchorer(dc, cfg, guard); err != nil {
			s.anchorErr = "anchoring off: " + err.Error()
			log.Print(s.anchorErr)
		} else {
			s.office.Anchorer = a
			accounts = append(accounts, a.Evidence())
		}
	}
	if s.startupErr == "" {
		s.shop, s.shopOff = newShop(s.office, dc, cfg.DataDir, os.Getenv)
		if s.shop == nil {
			log.Print("shop off: " + s.shopOff)
		} else if s.shop.Treasury != nil {
			accounts = append(accounts, s.shop.TreasuryEvidence())
		}
		if s.shop != nil {
			if s.shop.Wallet, s.walletOff = newWallet(s.shop, dc, os.Getenv); s.shop.Wallet != nil {
				accounts = append(accounts, s.shop.CheckoutEvidence())
			} else {
				log.Print("wallet store off: " + s.walletOff)
			}
		}
	}
	if s.startupErr == "" {
		if _, err := s.office.AttestStartup(evidence(dc, s.keys, accounts, s.app)); err != nil {
			s.attestErr = err.Error()
			log.Printf("startup attestation failed: %v", err)
		}
	}
	return s, nil
}

// giveKeys hands each toolset that holds keys its key function, turning off any that cannot get
// one, and collects the accounts they hold for the startup attestation.
func (s *server) giveKeys(on []tools.Toolset) []tools.Toolset {
	var kept []tools.Toolset
	for _, ts := range on {
		if u, ok := ts.(tools.UsesKeys); ok {
			if s.tsKeys == nil {
				s.toolsetsOff[ts.Name()] = "needs a key derived in the TEE, and there is none here"
				continue
			}
			if err := u.UseKeys(s.tsKeys); err != nil {
				s.toolsetsOff[ts.Name()] = "cannot derive its key in the TEE: " + err.Error()
				continue
			}
		}
		if h, ok := ts.(tools.HasAccounts); ok {
			for _, a := range h.Accounts() {
				s.tsAccounts = append(s.tsAccounts, a)
			}
		}
		kept = append(kept, ts)
	}
	return kept
}

// directorModel is the Director's model client, from the office settings.
func directorModel(cfg config.Config) *model.Client {
	params := map[string]any{
		"reasoning_effort": cfg.ReasoningEffort,
		"max_tokens":       float64(cfg.MaxTokens),
		"temperature":      cfg.Temperature,
		"seed":             float64(cfg.Seed),
	}
	if cfg.ModelProvider != nil {
		params["provider"] = cfg.ModelProvider
	}
	return model.NewEndpoint(model.Endpoint{BaseURL: cfg.ModelBaseURL, APIKey: cfg.ModelAPIKey, Model: cfg.ModelName,
		Params: params, Timeout: cfg.ModelTimeout}, nil)
}

// setUpManager builds the toolsets that are on and, if there are any and a manager key is set,
// the manager. Toolsets register themselves; the toolset_*.go files in this directory import them.
func (s *server) setUpManager(cfg config.Config, env tools.Env) {
	on, off, err := tools.Build(env)
	s.toolsetsOff = off
	if err == nil {
		on = s.giveKeys(on)
	}
	switch {
	case err != nil:
		s.managerErr = err.Error()
	case cfg.ManagerAPIKey == "":
		s.managerErr = "manager off: MANAGER_API_KEY is not set"
	case len(on) == 0:
		s.managerErr = "manager off: no toolset is on"
	default:
		for _, ts := range on {
			if u, ok := ts.(tools.UsesLog); ok {
				u.UseLog(s.office.Store)
			}
		}
		// The manager's model and step limit are operating parameters, chosen by the Director; the
		// office holds only the endpoint and its key.
		s.office.Manager = &office.Manager{Toolsets: on, BriefPath: cfg.ManagerBriefPath,
			NewModel: func(id string) *model.Client {
				return model.NewEndpoint(model.Endpoint{BaseURL: cfg.ManagerBaseURL, APIKey: cfg.ManagerAPIKey,
					Model: id, Params: cfg.ManagerParams, Timeout: cfg.ModelTimeout}, nil)
			}}
	}
	if s.managerErr != "" {
		log.Print(s.managerErr)
	}
}

// newAnchorer derives the anchor account inside the TEE. The key depends on the app's identity and
// the domain, so it survives redeploys, and no person or system outside the TEE ever holds it.
func newAnchorer(dc *dstack.Client, cfg config.Config, guard *private.Guard) (*office.Anchorer, error) {
	seed, err := dc.GetKey(office.AnchorDomain, "secp256k1")
	if err != nil {
		return nil, err
	}
	guard.AddBytes(seed)
	acct, err := eth.NewAccount(seed)
	if err != nil {
		return nil, err
	}
	return &office.Anchorer{Account: acct, RPC: eth.NewRPC(cfg.AnchorRPC), ChainID: cfg.AnchorChainID,
		Heads: cfg.AnchorHeads, GitHub: cfg.GitHubAPI, Interval: cfg.AnchorInterval}, nil
}

// anchorLoop checks every few minutes and anchors when the heads changed and the interval passed.
func (s *server) anchorLoop() {
	every := 10 * time.Minute
	if s.office.Anchorer.Interval < every {
		every = s.office.Anchorer.Interval
	}
	time.Sleep(time.Minute)
	for {
		if _, why, err := s.office.RecordHeads(); err != nil {
			log.Printf("repo heads: %v", err)
		} else if why != "" && why != "heads unchanged" && !strings.HasPrefix(why, "heads recorded less") {
			log.Printf("repo heads skipped: %s", why)
		}
		if _, _, why, err := s.office.Anchor(false); err != nil {
			log.Printf("anchor: %v", err)
		} else if why != "" {
			log.Printf("anchor skipped: %s", why)
		}
		time.Sleep(every)
	}
}

func Main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	s, err := newServer(cfg)
	if err != nil {
		log.Fatal(err)
	}
	if s.office.Anchorer != nil {
		log.Printf("anchoring to %s from %s every %s", office.ChainName(cfg.AnchorChainID),
			s.office.Anchorer.Account.Hex(), cfg.AnchorInterval)
		go s.anchorLoop()
	}
	if s.shop != nil {
		log.Printf("shop open on %s", office.ChainName(s.shop.ChainID))
		go s.shopLoop()
	}
	srv := &http.Server{Addr: cfg.Listen, Handler: s.routes(), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: time.Minute, WriteTimeout: cfg.ModelTimeout + 2*time.Minute}
	log.Printf("director-office %s listening on %s; %d entries; signed=%v", cfg.ServiceVersion, cfg.Listen,
		s.office.Store.Len(), len(s.keys) > 0)
	log.Fatal(srv.ListenAndServe())
}

// collectSources are the vendor records the office can collect with keys it already holds, such
// as the manager's OpenRouter key. A source without its key is left out.
func collectSources(cfg config.Config, getenv func(string) string, o *office.Office, appID any) []collect.Source {
	var out []collect.Source
	if cfg.ManagerAPIKey != "" && strings.Contains(cfg.ManagerBaseURL, "openrouter.ai") {
		out = append(out, &collect.OpenRouter{Base: cfg.ManagerBaseURL, Key: cfg.ManagerAPIKey, Calls: o.OpenRouterCalls})
	}
	list := func(name, def string) []string {
		v := getenv(name)
		if v == "" {
			v = def
		}
		var xs []string
		for _, x := range strings.Split(v, ",") {
			if x = strings.TrimSpace(x); x != "" {
				xs = append(xs, x)
			}
		}
		return xs
	}
	if key := getenv("PHALA_READ_API_KEY"); key != "" {
		def := ""
		if id := entry.Str(appID); id != "" {
			def = "app_" + id
		}
		base := getenv("PHALA_API_BASE")
		if base == "" {
			base = "https://cloud-api.phala.com/api/v1"
		}
		if cvms := list("PHALA_CVMS", def); len(cvms) > 0 {
			out = append(out, &collect.Phala{Base: base, Key: key, Header: getenv("PHALA_API_HEADER"), CVMs: cvms})
		}
	}
	if tok := getenv("GITHUB_READ_TOKEN"); tok != "" {
		out = append(out, &collect.GitHub{Base: cfg.GitHubAPI, Token: tok, Org: "Coeternal-LLC", MaxLogs: 20,
			Repos: list("GITHUB_REPOS", "Coeternal-LLC/director-office,Coeternal-LLC/company-log")})
	}
	if tok, acct := getenv("CLOUDFLARE_AUDIT_TOKEN"), getenv("CLOUDFLARE_ACCOUNT_ID"); tok != "" && acct != "" {
		out = append(out, &collect.Cloudflare{Base: "https://api.cloudflare.com/client/v4", Token: tok, Account: acct})
	}
	return out
}
