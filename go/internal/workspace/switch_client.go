package workspace

import (
	"bytes"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/action"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
)

type clientMove struct {
	Client    string `json:"client"`
	From      string `json:"from"`
	To        string `json:"to"`
	Frozen    string `json:"fenced_and_archived_sha256"`
	Identity  string `json:"identity_sha256"`
	Secondary string `json:"secondary_ref,omitempty"`
	Github    string `json:"github,omitempty"`
	GithubID  int64  `json:"github_id,omitempty"`
	Gitlab    string `json:"gitlab,omitempty"`
	GitlabID  int64  `json:"gitlab_id,omitempty"`
	Direct    object `json:"direct,omitempty"`
	Relay     object `json:"relay,omitempty"`
	Wallet    string `json:"wallet,omitempty"`
	Tx        string `json:"transaction,omitempty"`
	Anchor    string `json:"anchor_sha256,omitempty"`
}

var providers = map[string]string{"base": "https://mainnet.base.org", "publicnode": "https://base-rpc.publicnode.com", "direct": "https://inference.phala.com/v1", "relay": "https://openrouter.ai/api/v1", "github": "https://api.github.com", "gitlab": "https://gitlab.com/api/v4"}
var pair = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,100}/[A-Za-z0-9_-][A-Za-z0-9_.-]{0,100}$`)
var wallet = regexp.MustCompile("^0x[0-9a-f]{40}$")
var commit = regexp.MustCompile("^[0-9a-f]{40}$")

func switchClient(j job, p action.Plan, w *broker) (action.Plan, execute, error) {
	var x clientMove
	if parse(j.Args, &x) != nil || j.Maximum != 0 || !digest.MatchString(x.Frozen) || !digest.MatchString(x.Identity) || !filepath.IsAbs(w.switchDir) || x.From == x.To {
		return p, nil, invalid
	}
	p.Capability = "10.5"
	data := map[string]string{}
	var name string
	if x.Client != "stamp" && (j.Credential == "" || !w.pin(p, "secondary", x.Secondary)) {
		return p, nil, invalid
	}
	switch x.Client {
	case "git":
		if !pair.MatchString(x.Github) || !pair.MatchString(x.Gitlab) || x.GithubID < 1 || x.GitlabID < 1 || x.GithubID >= 1<<53 || x.GitlabID >= 1<<53 {
			return p, nil, invalid
		}
		name = "remote.gitconfig"
		for provider, path := range map[string]string{"github": x.Github, "gitlab": x.Gitlab} {
			data[provider] = "[remote \"origin\"]\n\turl = https://" + provider + ".com/" + path + ".git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
		}
	case "model":
		p.Company = "creator"
		name = "routes.json"
		for side, env := range map[string]object{"direct": x.Direct, "relay": x.Relay} {
			b := obj(env["body"])
			wire, e := jcs.Encode(b)
			signature := signing.Signature{Alg: signing.Ed25519, PublicKey: w.routeKey, Sig: str(env["signature"])}
			if e != nil || len(env) != 2 || signing.VerifyNS(signature, "coeternal-director-routes-v1", string(wire)) != nil || b["schema"] != "coeternal.director-routes/v1" || b["principal"] != "Creator" || b["first"] != side || !pair.MatchString(str(b["director"])) || b["machine"] != nil || b["certificate_sha256"] != nil {
				return p, nil, invalid
			}
			owner, e := signing.ParsePublicKeyLine(w.routeKey)
			witness, we := signing.ParsePublicKeyLine(str(b["witness"]))
			if e != nil || we != nil || bytes.Equal(owner, witness) || len(b) != 13 {
				return p, nil, invalid
			}
			issued, _ := entry.Int(b["issued_at"])
			expires, _ := entry.Int(b["expires"])
			if issued == 0 || int64(issued) > time.Now().Unix() || int64(expires) < j.Expires || b["direct_key_sha256"] != hash(w.Secrets[j.Credential]) || b["relay_key_sha256"] != hash(w.Secrets[x.Secondary]) {
				return p, nil, invalid
			}
			for _, f := range []string{"weights_sha256", "charter_sha256", "params_sha256", "cap_evidence_sha256"} {
				if !digest.MatchString(str(b[f])) {
					return p, nil, invalid
				}
			}
			binding := object{}
			for k, v := range b {
				if k != "first" {
					binding[k] = v
				}
			}
			if fingerprint(binding) != x.Identity {
				return p, nil, invalid
			}
			encoded, e := jcs.Encode(env)
			if e != nil {
				return p, nil, invalid
			}
			data[side] = string(encoded)
		}
	case "stamp":
		if !wallet.MatchString(x.Wallet) || !strings.HasPrefix(x.Tx, "0x") || !digest.MatchString(x.Tx[2:]) || !digest.MatchString(x.Anchor) || j.Credential != "" || x.Secondary != "" {
			return p, nil, invalid
		}
		name = "client.json"
		for _, provider := range []string{"base", "publicnode"} {
			data[provider] = string(args(object{"ANCHOR_CHAIN_ID": 8453, "ANCHOR_RPC_URL": providers[provider]}))
		}
	default:
		return p, nil, invalid
	}
	if data[x.From] == "" || data[x.To] == "" {
		return p, nil, invalid
	}
	p.Key = fingerprint([]string{j.Operation, x.Client, j.Account, x.From, x.To, x.Identity})
	obj(p.Payload)["selector_directory_sha256"] = hash(w.switchDir)
	return p, func(s *session) (any, error) {
		if e := s.check(); e != nil {
			return nil, e
		}
		for _, side := range []string{x.From, x.To} {
			var ok bool
			switch x.Client {
			case "git":
				ok = s.git(x, side)
			case "model":
				ok = s.model(x, side)
			case "stamp":
				ok = s.stamp(x, side)
			}
			if !ok {
				return nil, uncertain
			}
		}
		confirm := j.Operation == "confirm-client"
		if err := s.install(name, data[x.From], data[x.To], confirm); err != nil {
			return nil, err
		}
		return object{"id": s.id, "selected": x.To, "client_sha256": hash(data[x.To]), "readback": confirm, "identity_sha256": x.Identity}, nil
	}, nil
}

// The trusted launcher owns this dedicated directory and fences writers.
// Do not edit live machine settings, run Git, install a hook or move a key.
func (s *session) install(name, old, next string, confirm bool) error {
	d, e := os.Lstat(s.switchDir)
	if e != nil || !d.IsDir() || d.Mode().Perm() != 0700 {
		return invalid
	}
	dir, e := os.Open(s.switchDir)
	if e != nil {
		return invalid
	}
	defer dir.Close()
	if syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return invalid
	}
	path := filepath.Join(s.switchDir, name)
	same := func(want string) bool {
		f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if e != nil {
			return false
		}
		defer f.Close()
		st, e := f.Stat()
		if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
			return false
		}
		b, e := io.ReadAll(io.LimitReader(f, 1<<20))
		return e == nil && bytes.Equal(b, []byte(want)) && st.Size() == int64(len(want))
	}
	if !confirm {
		if !same(old) {
			return invalid
		}
		f, e := os.CreateTemp(s.switchDir, ".selector-")
		if e != nil {
			return invalid
		}
		defer os.Remove(f.Name())
		if _, e = f.WriteString(next); e == nil {
			e = f.Sync()
		}
		if err := f.Close(); err != nil || e != nil || s.check() != nil || !same(old) {
			return invalid
		}
		if os.Rename(f.Name(), path) != nil || dir.Sync() != nil {
			return uncertain
		}
	}
	if !same(next) || s.check() != nil {
		return uncertain
	}
	return nil
}

func (s *session) model(x clientMove, side string) bool {
	model := str(obj(x.Direct["body"])["director"])
	if side == "direct" {
		r, e := s.json("GET", providers[side]+"/models", s.secret, nil)
		if e == nil {
			for _, v := range array(r["data"]) {
				if obj(v)["id"] == model {
					return true
				}
			}
		}
	} else {
		r, e := s.json("GET", providers[side]+"/models/"+model+"/endpoints", s.Secrets[x.Secondary], nil)
		if e == nil && obj(r["data"])["id"] == model {
			for _, v := range array(obj(r["data"])["endpoints"]) {
				if strings.EqualFold(str(obj(v)["provider_name"]), "phala") && obj(v)["status"] == float64(0) {
					return true
				}
			}
		}
	}
	return false
}

// No transaction submission, signing key, pending nonce or chain change.
func (s *session) stamp(x clientMove, side string) bool {
	rpc := func(method string, params ...any) any {
		if params == nil {
			params = []any{}
		}
		r, e := s.json("POST", providers[side], "", object{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
		if e != nil || r["jsonrpc"] != "2.0" || r["id"] != float64(1) || r["error"] != nil {
			return nil
		}
		return r["result"]
	}
	if rpc("eth_chainId") != "0x2105" {
		return false
	}
	tx := obj(rpc("eth_getTransactionByHash", x.Tx))
	receipt := obj(rpc("eth_getTransactionReceipt", x.Tx))
	qty := func(v any) int64 {
		n, e := strconv.ParseInt(strings.TrimPrefix(str(v), "0x"), 16, 64)
		if e != nil || n < 0 || "0x"+strconv.FormatInt(n, 16) != v {
			return -1
		}
		return n
	}
	number := str(tx["blockNumber"])
	if qty(number) < 0 || tx["hash"] != x.Tx || tx["chainId"] != "0x2105" || tx["from"] != x.Wallet || tx["to"] != x.Wallet || tx["value"] != "0x0" || tx["input"] != "0x"+hex.EncodeToString([]byte(entry.AnchorPrefix))+x.Anchor || receipt["transactionHash"] != x.Tx || receipt["blockNumber"] != number || receipt["status"] != "0x1" {
		return false
	}
	block := obj(rpc("eth_getBlockByNumber", number, false))
	final := obj(rpc("eth_getBlockByNumber", "finalized", false))
	id := str(block["hash"])
	if !strings.HasPrefix(id, "0x") || !digest.MatchString(id[2:]) || tx["blockHash"] != id || receipt["blockHash"] != id || block["number"] != number || qty(final["number"]) < qty(number) || !slices.Contains(array(block["transactions"]), any(x.Tx)) {
		return false
	}
	latest := rpc("eth_getTransactionCount", x.Wallet, "latest")
	pending := rpc("eth_getTransactionCount", x.Wallet, "pending")
	return qty(latest) > 0 && qty(tx["nonce"]) >= 0 && qty(tx["nonce"])+1 == qty(latest) && str(pending) == str(latest) && fingerprint([]any{x.Tx, id, x.Anchor, latest}) == x.Identity
}

// Compare every branch/tag and every open issue/review, including duplicate
// titles. A full page is ambiguous in this bounded profile and blocks the move.
func (s *session) git(x clientMove, side string) bool {
	gh := side == "github"
	key, repo, id, base, field, sha :=
		s.secret, x.Github, x.GithubID, "/repos/"+x.Github, "full_name", "sha"
	if !gh {
		key, repo, id, base, field, sha = s.Secrets[x.Secondary], x.Gitlab, x.GitlabID, "/projects/"+strconv.FormatInt(x.GitlabID, 10), "path_with_namespace", "id"
	}
	base = providers[side] + base
	status, e := s.json("GET", base, key, nil)
	branch := str(status["default_branch"])
	if e != nil || status["id"] != float64(id) || status[field] != repo || branch == "" || status["archived"] != false || status["visibility"] != "private" && status["visibility"] != "public" {
		return false
	}
	if gh && (status["disabled"] != false || status["has_issues"] != true) || !gh && (status["issues_enabled"] != true || status["merge_requests_enabled"] != true) {
		return false
	}
	list := func(path string) []any {
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		b, e := s.request("GET", base+path+sep+"per_page=100&page=1", key, "", nil)
		v, err := jcs.Decode(b)
		if e != nil || err != nil || len(array(v)) >= 100 {
			return nil
		}
		return array(v)
	}
	refs := map[string]string{}
	for _, kind := range []string{"branches", "tags"} {
		path := "/" + kind
		if !gh {
			path = "/repository" + path
		}
		rows := list(path)
		if rows == nil {
			return false
		}
		for _, raw := range rows {
			r := obj(raw)
			name := str(r["name"])
			value := str(obj(r["commit"])[sha])
			key := kind + "/" + name
			if name == "" || !commit.MatchString(value) || refs[key] != "" || kind == "branches" && name == branch && r["protected"] != true {
				return false
			}
			refs[key] = value
		}
	}
	if refs["branches/"+branch] == "" {
		return false
	}
	work := []string{}
	keys := []string{"/issues?state=open"}
	if !gh {
		keys = []string{"/issues?state=opened&scope=all", "/merge_requests?state=opened&scope=all"}
	}
	seen := map[string]bool{}
	for _, path := range keys {
		rows := list(path)
		if rows == nil {
			return false
		}
		for _, raw := range rows {
			r := obj(raw)
			isPR := r["pull_request"] != nil || strings.HasPrefix(path, "/merge_requests")
			body, num, state := r["body"], r["number"], "open"
			if !gh {
				body, num, state = r["description"], r["iid"], "opened"
			}
			local, ok := entry.Int(num)
			key := fingerprint([]any{isPR, local})
			_, text := body.(string)
			if !ok || local <= 0 || seen[key] || !text && body != nil || r["state"] != state || str(r["title"]) == "" {
				return false
			}
			seen[key] = true
			work = append(work, fingerprint([]any{isPR, r["title"], strings.ReplaceAll(str(body), "\r\n", "\n")}))
		}
	}
	slices.Sort(work)
	return fingerprint([]any{branch, status["visibility"], refs, work}) == x.Identity
}
