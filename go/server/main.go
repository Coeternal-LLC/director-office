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
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/approval"
	"github.com/Coeternal-LLC/director-office/go/internal/collect"
	"github.com/Coeternal-LLC/director-office/go/internal/config"
	"github.com/Coeternal-LLC/director-office/go/internal/core"
	"github.com/Coeternal-LLC/director-office/go/internal/dstack"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	"github.com/Coeternal-LLC/director-office/go/internal/gateway"
	"github.com/Coeternal-LLC/director-office/go/internal/ghapp"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/model"
	"github.com/Coeternal-LLC/director-office/go/internal/office"
	"github.com/Coeternal-LLC/director-office/go/internal/private"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
	"github.com/Coeternal-LLC/director-office/go/internal/store"
	"github.com/Coeternal-LLC/director-office/go/internal/tools"
	"github.com/Coeternal-LLC/director-office/go/internal/toolsets/compliance"
)

type server struct {
	pages      chan struct{}
	ops        *operations
	commerce   *commerce
	authority  *core.Client
	gate       *gateway.Gateway
	cfg        config.Config
	office     *office.Office
	model      office.Model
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
		return map[string]any{"in_tee": true, "error": "guest identity unavailable"}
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
		out["quote_error"] = "guest quote unavailable"
		return out
	}
	rd := sha256.Sum256(canon)
	out["quote_report_data"] = hex.EncodeToString(rd[:])
	q, err := dc.Attest(rd[:])
	if err != nil {
		out["quote_error"] = "guest quote unavailable"
		return out
	}
	out["quote"], out["quote_format"] = q, "dstack.attest.v1"
	return out
}

func newServer(cfg config.Config) (*server, error) {
	dc := dstack.New(cfg.DstackSocket)
	director, err := configuredDirector(cfg, os.Getenv)
	if err != nil {
		return nil, err
	}
	s := &server{pages: make(chan struct{}, 4), cfg: cfg, model: director, app: appInfo(dc)}
	guard := &private.Guard{}
	guard.AddEnv(os.Environ())
	settings, err := gateway.Load(os.Getenv)
	if err != nil {
		return nil, err
	}
	service := map[string]any{"version": cfg.ServiceVersion, "app_id": s.app["app_id"], "compose_hash": s.app["compose_hash"]}
	conf := core.Config{Data: cfg.DataDir, Charter: cfg.CharterPath, Service: service, Checkpoint: os.Getenv("GATEWAY_STATE_DIR"), Bootstrap: os.Getenv("GATEWAY_BOOTSTRAP_HEAD")}
	if dc.Available() {
		conf.SignerSocket = cfg.DstackSocket
	}
	if err = s.controls(&conf, os.Getenv); err != nil {
		return nil, err
	}
	if s.commerce, err = newCommerce(os.Getenv); err != nil {
		return nil, err
	}
	if s.commerce != nil {
		conf.Commerce = s.commerce.config
		if s.ops != nil {
			s.commerce.permit = s.ops.permit
		}
	}
	if os.Getenv("COMPLIANCE") == "on" {
		if !dc.Available() {
			return nil, fmt.Errorf("calendar tools require a signing Office")
		}
		service["compliance"] = true
	}
	if settings != nil {
		if conf.Checkpoint == "" || !dc.Available() {
			return nil, fmt.Errorf("gateway requires a signed Office and a checkpoint")
		}
		service["gateway"] = settings.Routes()
		conf.GatewaySecret = settings.BootstrapSecret()
		settings.Protect(func(v string) { guard.Add(v) })
	}
	s.authority, s.keys, err = core.Open(conf)
	if err != nil {
		return nil, fmt.Errorf("Office authority startup: %w", err)
	}
	initialized := false
	defer func() {
		if !initialized {
			s.close()
		}
	}()
	if err = s.mountAdapters(os.Getenv); err != nil {
		return nil, err
	}
	st, err := store.FromCore(s.authority)
	if err != nil {
		return nil, err
	}
	s.office = &office.Office{CharterPath: cfg.CharterPath, Model: s.model, Store: st, Guard: guard, Service: service}
	if rs, names, err := private.LoadRecipients(cfg.RecipientsPath); err != nil {
		s.privateErr = "private files off, check the configured recipients"
		log.Print(s.privateErr)
	} else {
		s.office.Private = &office.PrivateFiles{Dir: filepath.Join(cfg.DataDir, "private"), Recipients: rs, Names: names}
	}
	if dc.Available() {
		s.tsKeys = dc.GetKey
	}
	s.attachDirectorBrowser(os.Getenv)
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
	if s.ops != nil {
		original := s.office.AuditSetup
		s.office.AuditSetup = func(all []entry.Entry, req office.AuditRequest, now time.Time) (office.AuditPlan, error) {
			plan, err := original(all, req, now)
			if !s.ops.permit("") || !approval.Appointed(all, "auditor") {
				plan.Auditor = nil
			}
			return plan, err
		}
	}
	if s.ops == nil {
		s.setUpGitHub(cfg, dc)
	}
	s.sources = collectSources(cfg, os.Getenv, s.office, s.app["app_id"])
	if s.ops != nil || s.commerce != nil {
		s.cardsOff = "separate commerce profile"
		s.shopOff = s.cardsOff
	} else if s.cards, s.cardsSecret, s.cardsOff = newCards(s.office, os.Getenv); s.cards == nil {
		log.Printf("cards: off: %s", s.cardsOff)
	}
	accounts := append([]any{}, s.tsAccounts...)
	if s.ops == nil && dc.Available() && s.startupErr == "" && !cfg.AnchorOff {
		if a, err := newAnchorer(dc, cfg, guard); err != nil {
			s.anchorErr = "anchoring off, signing account unavailable"
			log.Print(s.anchorErr)
		} else {
			s.office.Anchorer = a
			accounts = append(accounts, a.Evidence())
		}
	}
	if s.startupErr == "" && s.ops == nil && s.commerce == nil {
		s.shop, s.shopOff = newShop(s.office, dc, cfg.DataDir, os.Getenv)
		if s.shop == nil {
			log.Print("shop off: " + s.shopOff)
		} else if s.shop.Treasury != nil {
			accounts = append(accounts, s.shop.TreasuryEvidence())
		}
	}
	if s.startupErr == "" {
		ev := evidence(dc, s.keys, accounts, s.app)
		if s.ops != nil && (ev["quote"] == nil || s.office.Private == nil) {
			return nil, fmt.Errorf("controlled startup requires identity evidence and private record recipients")
		}
		if _, err := s.office.AttestStartup(ev); err != nil {
			s.attestErr = "attestation not recorded"
			log.Print(s.attestErr)
		}
	}
	if s.attestErr != "" {
		return nil, fmt.Errorf("startup attestation failed")
	}
	if settings != nil {
		s.gate, err = settings.Serve(&access{client: s.authority, config: settings})
		if err != nil {
			return nil, err
		}
		outstanding, err := s.gate.Outstanding()
		if err != nil {
			return nil, err
		}
		if len(outstanding) > 0 {
			go func() {
				for _, n := range outstanding {
					_, _ = s.gate.Reconcile(n)
				}
			}()
		}
	}
	initialized = true
	if s.startupErr == "" && s.cards != nil && s.cards.Printer != nil {
		go func() { // print orders a stop left unplaced
			if n, err := s.cards.PrintPending(); n > 0 || err != nil {
				log.Printf("cards: recovered %d pending orders, needs reconciliation=%t", n, err != nil)
			}
		}()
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
				s.toolsetsOff[ts.Name()] = "TEE key unavailable"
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

func (s *server) setUpManager(cfg config.Config, env tools.Env) {
	on, off, err := tools.Build(env)
	s.toolsetsOff = off
	if s.ops != nil || s.commerce != nil {
		kept := on[:0]
		for _, ts := range on {
			switch ts.Name() {
			case "compliance", "gateway", "computer":
				kept = append(kept, ts)
			default:
				off[ts.Name()] = "outside controlled profile"
			}
		}
		on = kept
	}
	if err == nil {
		on = s.giveKeys(on)
	}
	switch {
	case err != nil:
		s.managerErr = "manager off, invalid tool configuration"
	case cfg.ManagerAPIKey == "":
		s.managerErr = "manager off: MANAGER_API_KEY is not set"
	case len(on) == 0:
		s.managerErr = "manager off: no toolset is on"
	default:
		for _, ts := range on {
			if calendar, ok := ts.(*compliance.Toolset); ok {
				calendar.UseCalendar(s.authority.CalendarTool)
			}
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
	if s.ops != nil && s.office.Manager != nil {
		s.office.Manager.Eligible = func(rows []entry.Entry) bool { return s.ops.permit("") && approval.Appointed(rows, "manager") }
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

func waitFor(ctx context.Context, delay time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(delay):
		return ctx.Err() == nil
	}
}

// Check for changed heads until shutdown begins.
func (s *server) anchorLoop(ctx context.Context) {
	every := 10 * time.Minute
	if s.office.Anchorer.Interval < every {
		every = s.office.Anchorer.Interval
	}
	for delay := time.Minute; waitFor(ctx, delay); delay = every {
		if _, why, err := s.office.RecordHeads(); err != nil {
			log.Print("repo head observation failed")
		} else if why != "" && why != "heads unchanged" && !strings.HasPrefix(why, "heads recorded less") {
			log.Printf("repo heads skipped: %s", why)
		}
		if ctx.Err() != nil {
			return
		}
		if _, _, why, err := s.office.Anchor(false); err != nil {
			log.Print("anchor unconfirmed, check signed intent and chain receipt")
		} else if why != "" {
			log.Printf("anchor skipped: %s", why)
		}
	}
}

func Main() {
	if len(os.Args) == 2 && os.Args[1] == "--gateway-child" {
		if err := gateway.RunChild(); err != nil {
			log.Fatal(err)
		}
		return
	}
	if len(os.Args) > 1 {
		if len(os.Args) != 2 || os.Args[1] != "--no-fulfillment" {
			log.Fatal("usage: director-office [--no-fulfillment]")
		}
		for _, name := range []string{"PRINTIFY_API_TOKEN", "PRINTFUL_API_KEY", "PRINTIFY_SHOP_ID", "PRINTIFY_MANUAL_APPROVAL", "TEST_SHIP_TO", "DESIGN_OPENROUTER_KEY", "DESIGN_MODEL", "COMPUTER_TOKEN"} {
			if err := os.Unsetenv(name); err != nil {
				log.Fatal(err)
			}
		}
		if err := os.Setenv("CARDS_PRINT", "off"); err != nil {
			log.Fatal(err)
		}
	}
	cfg, err := config.Load()
	if err != nil {
		// Parse errors can include the supplied value. Report only the
		// setting name from the fixed prefix produced by config.Load.
		field, _, _ := strings.Cut(err.Error(), ":")
		log.Fatalf("invalid configuration for %s", field)
	}
	s, err := newServer(cfg)
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	defer s.close()
	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		s.close()
		log.Fatal("cannot listen on the configured Office address")
	}
	if s.office.Anchorer != nil {
		log.Printf("anchoring to %s from %s every %s", office.ChainName(cfg.AnchorChainID),
			s.office.Anchorer.Account.Hex(), cfg.AnchorInterval)
		go s.anchorLoop(ctx)
	}
	if s.shop != nil {
		log.Printf("shop open on %s", office.ChainName(s.shop.ChainID))
		go s.shopLoop(ctx)
	}
	srv := &http.Server{Addr: cfg.Listen, Handler: s.routes(), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: time.Minute, WriteTimeout: cfg.ModelTimeout + 2*time.Minute}
	log.Printf("director-office %s listening on %s; %d entries; signed=%v", cfg.ServiceVersion, cfg.Listen,
		s.office.Store.Len(), len(s.keys) > 0)
	if s.gate != nil {
		srv.RegisterOnShutdown(func() { _ = s.gate.Close() })
	}
	if err := serve(ctx, srv, listener); err != nil {
		s.close()
		log.Fatal("service interrupted, reconcile pending operations")
	}
}

// A planned stop closes intake first. Keep the writer and admitted HTTP
// callbacks alive for the operation window plus the cleanup allowance.
func serve(ctx context.Context, srv *http.Server, l net.Listener) error {
	done := make(chan error, 1)
	go func() { done <- srv.Serve(l) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		drain, cancel := context.WithTimeout(context.Background(), 195*time.Second)
		defer cancel()
		return srv.Shutdown(drain)
	}
}

// collectSources are the vendor records the office can collect with keys it already holds, such
// as the manager's OpenRouter key. A source without its key is left out.
func collectSources(cfg config.Config, getenv func(string) string, o *office.Office, appID any) []collect.Source {
	var out []collect.Source
	if cfg.ManagerAPIKey != "" && collect.IsOpenRouter(cfg.ManagerBaseURL) {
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
	out = append(out, workspaceSources(getenv, o)...)
	return out
}
