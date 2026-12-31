// Package routing selects a transport for the already appointed Director.
// The normal single-endpoint configuration remains independent of the
// opt-in signed policy and its private evidence exchange.
package routing

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/model"
	"github.com/Coeternal-LLC/director-office/go/internal/office"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
)

const (
	directURL = "https://inference.phala.com/v1"
	relayURL  = "https://openrouter.ai/api/v1"
	policyNS  = "coeternal-director-routes-v1"
	proofNS   = "coeternal-director-route-receipt-v1"
)

type plan struct {
	Schema      string `json:"schema"`
	Principal   string `json:"principal"`
	Director    string `json:"director"`
	Weights     string `json:"weights_sha256"`
	Charter     string `json:"charter_sha256"`
	Params      string `json:"params_sha256"`
	DirectKey   string `json:"direct_key_sha256"`
	RelayKey    string `json:"relay_key_sha256"`
	CapEvidence string `json:"cap_evidence_sha256"`
	Witness     string `json:"witness"`
	First       string `json:"first"`
	IssuedAt    int64  `json:"issued_at"`
	Expires     int64  `json:"expires"`
}

type routes struct {
	direct, relay                    *model.Client
	home, charter, authority, digest string
	dir                              os.FileInfo
	plan                             plan
	wait                             time.Duration
}

var _ office.ToolModel = (*routes)(nil)

var (
	validDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)
	invalid     = errors.New("ineligible Director route configuration or evidence")
)

// Director keeps the existing endpoint only when every route setting is
// absent. Never downgrade a partial or unsupported configuration at startup.
func Director(ep model.Endpoint, charter string, env func(string) string) (office.Model, error) {
	home, authority := env("DIRECTOR_ROUTES"), env("DIRECTOR_ROUTE_AUTHORITY")
	key := env("DIRECTOR_RELAY_API_KEY")
	if env("DIRECTOR_MACHINE") != "" {
		return nil, errors.New("the configured Director machine requires its core controller")
	}
	if home == "" && authority == "" && key == "" {
		return model.NewEndpoint(ep, nil), nil
	}
	if home == "" || authority == "" || key == "" || ep.BaseURL != directURL {
		return nil, invalid
	}
	for _, role := range []string{"MANAGER_API_KEY", "AUDITOR_API_KEY"} {
		if other := env(role); other == key || other == ep.APIKey {
			return nil, invalid
		}
	}
	r, err := newRoutes(ep, key, relayURL, home, charter, authority, 20*time.Second)
	if err != nil {
		return nil, err
	}
	return r, nil
}

func newRoutes(ep model.Endpoint, key, relayBase, home, charter, authority string, wait time.Duration) (*routes, error) {
	dir, err := os.Lstat(home)
	if err != nil || !filepath.IsAbs(home) || !dir.IsDir() || dir.Mode().Perm()&0077 != 0 {
		return nil, invalid
	}
	p, digest, err := readPlan(home, authority)
	if err != nil {
		return nil, invalid
	}
	owner, e1 := signing.ParsePublicKeyLine(authority)
	witness, e2 := signing.ParsePublicKeyLine(p.Witness)
	params, e3 := jcs.Hash(ep.Params)
	provider, ok := ep.Params["provider"].(map[string]any)
	if e1 != nil || e2 != nil || e3 != nil || bytes.Equal(owner, witness) ||
		p.Schema != "coeternal.director-routes/v1" || p.Principal != "Creator" ||
		ep.Model == "" || p.Director != ep.Model || !validDigest.MatchString(p.Weights) ||
		!validDigest.MatchString(p.CapEvidence) || p.Params != params ||
		ep.APIKey == "" || key == "" || key == ep.APIKey ||
		p.DirectKey != sha([]byte(ep.APIKey)) || p.RelayKey != sha([]byte(key)) ||
		(p.First != "direct" && p.First != "relay") ||
		!ok || len(provider) != 1 || provider["aci_verified"] != true {
		return nil, invalid
	}
	for k := range ep.Params {
		switch k {
		case "provider", "max_tokens", "reasoning_effort", "temperature", "seed":
		default:
			return nil, invalid
		}
	}
	direct, err := model.NewRestricted(ep)
	if err != nil {
		return nil, invalid
	}
	other := ep
	other.BaseURL, other.APIKey = relayBase, key
	other.Params = direct.Describe()["params"].(map[string]any)
	other.Params["provider"] = map[string]any{
		"only": []string{"phala"}, "allow_fallbacks": false,
		"require_parameters": true, "data_collection": "deny",
	}
	relay, err := model.NewRestricted(other)
	if err != nil {
		return nil, invalid
	}
	r := &routes{direct: direct, relay: relay, home: home, dir: dir, charter: charter,
		authority: authority, digest: digest, plan: p, wait: wait}
	if err := r.check(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *routes) check() error {
	dir, err := os.Lstat(r.home)
	if err != nil || !os.SameFile(r.dir, dir) || dir.Mode().Perm()&0077 != 0 {
		return invalid
	}
	if _, err := os.Lstat(filepath.Join(r.home, "halt")); !os.IsNotExist(err) {
		return invalid
	}
	contents, err := os.ReadFile(r.charter)
	if err != nil || sha(contents) != r.plan.Charter {
		return invalid
	}
	_, digest, err := readPlan(r.home, r.authority)
	now := time.Now().Unix()
	if err != nil || digest != r.digest || now < r.plan.IssuedAt || now >= r.plan.Expires {
		return invalid
	}
	return nil
}

func (r *routes) Describe() map[string]any {
	v := r.direct.Describe()
	v["route_policy"] = r.digest
	v["alternate_base"] = r.relay.Describe()["base_url"]
	v["preferred_route"] = r.plan.First
	return v
}

func (r *routes) Complete(messages []map[string]any) (model.Call, error) {
	return r.CompleteWith(messages, nil)
}

func (r *routes) CompleteWith(messages []map[string]any, extra map[string]any) (model.Call, error) {
	if len(messages) == 0 || messages[0]["role"] != "system" {
		return nil, invalid
	}
	text, ok := messages[0]["content"].(string)
	if !ok || sha([]byte(text)) != r.plan.Charter {
		return nil, invalid
	}
	for _, message := range messages[1:] {
		switch message["role"] {
		case "user", "assistant", "tool":
		default:
			return nil, invalid
		}
	}
	route, client := r.plan.First, r.direct
	if route == "relay" {
		client = r.relay
	}
	var prior model.Call
	for {
		if err := r.check(); err != nil {
			if prior != nil {
				return prior, &model.CallError{Msg: err.Error(), Call: prior}
			}
			return nil, err
		}
		call, err := client.CompleteWith(messages, extra)
		if call == nil {
			return nil, err
		}
		call["route_policy"], call["route"], call["prior_attempt"] = r.digest, route, nil
		if prior != nil {
			call["prior_attempt"] = prior
		}
		if err != nil {
			// A restricted relay attempt never falls through to a direct call.
			// A direct attempt can use the named relay once after an explicit
			// availability refusal, never after ambiguity or a possible answer.
			retry := route == "direct" && availabilityRefusal(call)
			if call["response"] != nil {
				call["withheld_sha256"], _ = jcs.Hash(call["response"])
				call["response"] = nil
			}
			if retry {
				prior, route, client = call, "relay", r.relay
				continue
			}
			return call, err
		}
		if proof, err := r.confirm(route, call); err == nil {
			call["route_verification"] = proof
			return call, nil
		}
		const msg = "Director response withheld, missing or invalid independent route proof"
		call["withheld_sha256"], _ = jcs.Hash(call["response"])
		call["response"], call["error"] = nil, msg
		return call, &model.CallError{Msg: msg, Call: call}
	}
}

func availabilityRefusal(call model.Call) bool {
	status := call["http_status"]
	if !((status == 429.0 && call["error"] == "HTTP 429") || (status == 503.0 && call["error"] == "HTTP 503")) ||
		call["receipt_id"] != nil {
		return false
	}
	body, ok := call["response"].(map[string]any)
	if !ok || len(body) > 1 {
		return false
	}
	if len(body) == 0 {
		return true
	}
	switch detail := body["error"].(type) {
	case string:
		return detail != ""
	case map[string]any:
		_, id := detail["id"]
		_, choices := detail["choices"]
		return !id && !choices && len(detail) > 0
	default:
		return false
	}
}

func (r *routes) identity(route string, response map[string]any) bool {
	id, _ := response["id"].(string)
	provider, _ := response["provider"].(string)
	choices, _ := response["choices"].([]any)
	return response["model"] == r.plan.Director && len(id) > 0 && len(id) <= 250 &&
		len(choices) == 1 && (route != "relay" || strings.EqualFold(provider, "phala"))
}
