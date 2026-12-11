// Package config reads all settings from environment variables, so the same image runs anywhere.
package config

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	// Model backend (any OpenAI-compatible endpoint)
	ModelBaseURL    string
	ModelAPIKey     string
	ModelName       string
	ReasoningEffort string
	MaxTokens       int
	Temperature     float64
	Seed            int
	ModelTimeout    time.Duration
	// JSON sent as the request's `provider` field. Phala: require verified, channel-bound TEE
	// serving. OpenRouter would take e.g. {"order":["near-ai"],"allow_fallbacks":false,"require_parameters":true}
	ModelProvider any

	CharterPath string
	// RecipientsPath: who may read the private record, one age1pq1 recipient per line. Baked into
	// the image with the charter, so a change of readers is a reviewed, attested change.
	RecipientsPath string
	// Who may call /decide: caller name -> sha256 of that caller's bearer token. Only hashes are
	// configured, so the list is public (it sits in the compose file) and adding, removing or
	// rotating a caller is an ordinary deploy with no secret to update.
	Callers      map[string][32]byte
	DataDir      string
	Listen       string
	DstackSocket string

	// Anchoring log heads on Base from an account derived inside the TEE (see internal/office/anchor.go).
	AnchorOff      bool
	AnchorChainID  uint64
	AnchorRPC      string
	AnchorInterval time.Duration
	AnchorHeads    []string
	GitHubAPI      string

	// The manager: an outside model with tools (see internal/office/manager.go). Off unless
	// MANAGER_API_KEY is set and at least one toolset is on. Toolsets read their own settings
	// (see internal/tools), so they are not listed here.
	ManagerBaseURL   string
	ManagerAPIKey    string
	ManagerModel     string
	ManagerParams    map[string]any
	ManagerMaxSteps  int
	ManagerBriefPath string

	// The auditor: an outside model, from a different family than the manager, that reads the
	// office's reconciliation checks and writes findings (internal/office/audit.go). Without
	// AUDITOR_API_KEY, POST /audit logs the checks alone. AUDITOR_MODEL has no default in code: choosing
	// the auditor is a decision, set in deploy/docker-compose.yml.
	AuditorBaseURL string
	AuditorAPIKey  string
	AuditorModel   string
	AuditorParams  map[string]any

	// GitHub tokens (see internal/office/github.go). The office creates its own GitHub App at
	// /github/app/setup and keeps the key sealed; there is no setting for the key. OfficeURL is
	// the office's public base URL, for GitHub's callback. GitHubOIDC lists the Actions jobs that
	// may ask for tokens with their OIDC identity instead of a caller token; it is public, like
	// Callers.
	OfficeURL     string
	GitHubAppName string
	GitHubAppOrg  string
	GitHubOIDCAud string
	GitHubOIDC    []GitHubOIDCRule

	// Provenance, set at build time
	ServiceVersion string
}

// Version is set at build time with -ldflags "-X .../config.Version=<commit>".
var Version = "dev"

func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func Load() (Config, error) {
	c := Config{
		ModelBaseURL:    env("MODEL_BASE_URL", "https://inference.phala.com/v1"),
		ModelAPIKey:     os.Getenv("MODEL_API_KEY"),
		ModelName:       env("MODEL_NAME", "qwen/qwen4-35b-a3b"),
		ReasoningEffort: env("REASONING_EFFORT", "high"),
		CharterPath:     env("CHARTER_PATH", "/app/charter/CHARTER.md"),
		RecipientsPath:  env("RECORD_RECIPIENTS_PATH", "/app/charter/RECORD_RECIPIENTS"),
		DataDir:         env("DATA_DIR", "/data"),
		Listen:          env("LISTEN", ":8080"),
		DstackSocket:    env("DSTACK_SOCKET", "/var/run/dstack.sock"),
		ServiceVersion:  env("SERVICE_VERSION", Version),
	}
	var err error
	if c.MaxTokens, err = strconv.Atoi(env("MAX_TOKENS", "16000")); err != nil {
		return c, fmt.Errorf("MAX_TOKENS: %w", err)
	}
	if c.Temperature, err = strconv.ParseFloat(env("TEMPERATURE", "0"), 64); err != nil {
		return c, fmt.Errorf("TEMPERATURE: %w", err)
	}
	if c.Seed, err = strconv.Atoi(env("SEED", "42")); err != nil {
		return c, fmt.Errorf("SEED: %w", err)
	}
	secs, err := strconv.ParseFloat(env("MODEL_TIMEOUT_S", "600"), 64)
	if err != nil {
		return c, fmt.Errorf("MODEL_TIMEOUT_S: %w", err)
	}
	c.ModelTimeout = time.Duration(secs * float64(time.Second))
	if c.Callers, err = parseCallers(os.Getenv("TRIGGER_TOKENS_SHA256")); err != nil {
		return c, fmt.Errorf("TRIGGER_TOKENS_SHA256: %w", err)
	}
	c.AnchorOff = env("ANCHOR", "on") == "off"
	c.AnchorRPC = env("ANCHOR_RPC_URL", "https://mainnet.base.org")
	c.GitHubAPI = env("GITHUB_API", "https://api.github.com")
	if c.AnchorChainID, err = strconv.ParseUint(env("ANCHOR_CHAIN_ID", "8453"), 10, 64); err != nil {
		return c, fmt.Errorf("ANCHOR_CHAIN_ID: %w", err)
	}
	if c.AnchorInterval, err = time.ParseDuration(env("ANCHOR_INTERVAL", "6h")); err != nil || c.AnchorInterval < time.Minute {
		return c, fmt.Errorf("ANCHOR_INTERVAL: want a duration of at least 1m, like 6h")
	}
	for _, r := range strings.Split(env("ANCHOR_HEADS", "Coeternal-LLC/company-log,Coeternal-LLC/operator-log,Coeternal-LLC/ledger"), ",") {
		if r = strings.TrimSpace(r); r != "" {
			c.AnchorHeads = append(c.AnchorHeads, r)
		}
	}
	c.OfficeURL = strings.TrimRight(os.Getenv("OFFICE_URL"), "/")
	c.GitHubAppName = env("GITHUB_APP_NAME", "coeternal-office")
	c.GitHubAppOrg = env("GITHUB_APP_ORG", "Coeternal-LLC")
	c.GitHubOIDCAud = env("GITHUB_OIDC_AUDIENCE", "coeternal-office")
	if raw := os.Getenv("GITHUB_OIDC_REQUESTERS"); raw != "" {
		if err := json.Unmarshal([]byte(raw), &c.GitHubOIDC); err != nil {
			return c, fmt.Errorf("GITHUB_OIDC_REQUESTERS: %w", err)
		}
		for _, r := range c.GitHubOIDC {
			if !callerName.MatchString(r.Name) {
				return c, fmt.Errorf("GITHUB_OIDC_REQUESTERS: name %q: use lowercase letters, digits and dashes", r.Name)
			}
			if _, clash := c.Callers[r.Name]; clash {
				return c, fmt.Errorf("GITHUB_OIDC_REQUESTERS: %q is also a caller name", r.Name)
			}
		}
	}
	c.ManagerBaseURL = env("MANAGER_BASE_URL", "https://openrouter.ai/api/v1")
	c.ManagerAPIKey = os.Getenv("MANAGER_API_KEY")
	c.ManagerModel = env("MANAGER_MODEL", "google/gemini-4-carbon")
	c.ManagerBriefPath = env("MANAGER_BRIEF_PATH", "/app/charter/MANAGER_BRIEF.md")
	if c.ManagerMaxSteps, err = strconv.Atoi(env("MANAGER_MAX_STEPS", "12")); err != nil || c.ManagerMaxSteps < 1 {
		return c, fmt.Errorf("MANAGER_MAX_STEPS: want a positive whole number")
	}
	// OpenRouter: do not let providers keep or train on the company's data.
	if err := json.Unmarshal([]byte(env("MANAGER_PARAMS", `{"temperature":0.2,"max_tokens":4000,"provider":{"data_collection":"deny"}}`)), &c.ManagerParams); err != nil {
		return c, fmt.Errorf("MANAGER_PARAMS: %w", err)
	}
	c.AuditorBaseURL = env("AUDITOR_BASE_URL", "https://openrouter.ai/api/v1")
	c.AuditorAPIKey = os.Getenv("AUDITOR_API_KEY")
	c.AuditorModel = os.Getenv("AUDITOR_MODEL")
	if err := json.Unmarshal([]byte(env("AUDITOR_PARAMS", `{"max_tokens":8000,"reasoning":{"effort":"high"},"usage":{"include":true},"provider":{"data_collection":"deny"}}`)), &c.AuditorParams); err != nil {
		return c, fmt.Errorf("AUDITOR_PARAMS: %w", err)
	}
	if p := env("MODEL_PROVIDER", `{"aci_verified":true}`); p != "none" {
		if err := json.Unmarshal([]byte(p), &c.ModelProvider); err != nil {
			return c, fmt.Errorf("MODEL_PROVIDER: %w", err)
		}
	}
	return c, nil
}

// GitHubOIDCRule identifies an Actions job by its OIDC claims (see internal/ghapp.Rule).
type GitHubOIDCRule struct {
	Name        string `json:"name"`
	Repository  string `json:"repository"`
	WorkflowRef string `json:"workflow_ref"`
	Ref         string `json:"ref"`
	Environment string `json:"environment"`
}

var callerName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// parseCallers reads {"name": "<64 hex chars: sha256 of the token>", ...}. Empty means no callers.
func parseCallers(raw string) (map[string][32]byte, error) {
	out := map[string][32]byte{}
	if raw == "" {
		return out, nil
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return nil, err
	}
	for name, h := range m {
		if !callerName.MatchString(name) {
			return nil, fmt.Errorf("caller name %q: use lowercase letters, digits and dashes", name)
		}
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != 32 {
			return nil, fmt.Errorf("caller %q: want 64 hex characters (sha256 of the token)", name)
		}
		out[name] = [32]byte(b)
	}
	return out, nil
}
