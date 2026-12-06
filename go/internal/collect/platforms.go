package collect

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
)

// Phala collects the office's own CVM from Phala Cloud's API: its details and settings as Phala
// reports them, and its operations log (compose updates, power on/off, resizes, who triggered
// them).
type Phala struct {
	Base   string // https://cloud-api.phala.com/api/v1
	Key    string
	Header string // auth header name; X-API-Key unless set
	CVMs   []string
	HTTP   *http.Client
}

func (p *Phala) Name() string   { return "phala" }
func (p *Phala) System() string { return "Phala Cloud" }
func (p *Phala) Host() string   { u, _ := url.Parse(p.Base); return u.Host }
func (p *Phala) Gaps() []string {
	return []string{
		"a workspace-wide audit log (sign-ins, members, API keys created or revoked): Phala's API documents none",
		"credit balance and billing: Phala's API documents no endpoint for them; balance snapshots wait until it does",
		"dashboard actions that are not CVM operations, such as editing a deploy draft that is never applied",
		"operations from before Phala started recording correlation ids (early 2024)",
	}
}

func (p *Phala) auth() http.Header {
	h := p.Header
	if h == "" {
		h = "X-API-Key"
	}
	return http.Header{h: {p.Key}}
}

// Collect snapshots each CVM and lists operations started since the cursor.
func (p *Phala) Collect(cursor any) (*Record, error) {
	c, _ := cursor.(map[string]any)
	rec := &Record{Source: p.Name(), System: p.System(), Summary: map[string]any{}}
	next := map[string]any{}
	base := strings.TrimRight(p.Base, "/")
	for _, id := range p.CVMs {
		r, err := Get(p.HTTP, base+"/cvms/"+url.PathEscape(id), p.auth())
		if err != nil {
			return rec, err
		}
		rec.Responses = append(rec.Responses, r)
		if !CertainOK(r) {
			return rec, Errorf(r)
		}
		var cvm map[string]any
		json.Unmarshal(r.Body, &cvm)
		since := entry.Str(c[id])
		if since == "" {
			since = time.Now().Add(-30 * 24 * time.Hour).UTC().Format(time.RFC3339)
		}
		var ops []map[string]any
		cur := ""
		for page := 0; page < 10; page++ {
			q := url.Values{"limit": {"200"}, "start_time": {since}}
			if cur != "" {
				q.Set("cursor", cur)
			}
			or, err := Get(p.HTTP, base+"/cvms/"+url.PathEscape(id)+"/operations?"+q.Encode(), p.auth())
			if err != nil {
				return rec, err
			}
			rec.Responses = append(rec.Responses, or)
			if !CertainOK(or) {
				return rec, Errorf(or)
			}
			var out struct {
				Items      []map[string]any `json:"items"`
				NextCursor *string          `json:"next_cursor"`
			}
			json.Unmarshal(or.Body, &out)
			for _, it := range out.Items {
				if entry.Str(it["started_at"]) > since {
					ops = append(ops, it)
				}
			}
			if out.NextCursor == nil || *out.NextCursor == "" {
				break
			}
			cur = *out.NextCursor
		}
		sort.SliceStable(ops, func(a, b int) bool { return entry.Str(ops[a]["started_at"]) < entry.Str(ops[b]["started_at"]) })
		next[id] = since
		var list []any
		for _, o := range ops {
			next[id] = entry.Str(o["started_at"])
			list = append(list, map[string]any{"operation_type": o["operation_type"], "status": o["status"],
				"started_at": o["started_at"], "compose_hash": o["compose_hash"], "correlation_id": o["correlation_id"]})
		}
		if list == nil {
			list = []any{}
		}
		rec.Summary[id] = map[string]any{"status": cvm["status"], "compose_hash": firstOf(cvm, "compose_hash", "app_compose_hash"),
			"operations": list}
	}
	rec.Cursor = next
	return rec, nil
}

// GitHub collects what the org's repos say about who can change them: deploy keys, branch
// protection, the names of Actions secrets (never values), and Actions runs, each run's log
// archive kept before GitHub expires it; and who changed what (github_activity.go): pushes,
// merges, pull requests, branches, releases.
type GitHub struct {
	Base  string // https://api.github.com
	Token string // fine-grained, read-only: Administration, Secrets (names), Actions, Metadata
	Org   string
	Repos []string
	HTTP  *http.Client
	// MaxLogs caps how many run log archives one run downloads.
	MaxLogs int
	// Operators maps a lower-case GitHub login to its operator name ("wearsshoes" -> "rachel"),
	// the only way a person is named in the public summary (github_activity.go).
	Operators map[string]string
}

func (g *GitHub) Name() string   { return "github" }
func (g *GitHub) System() string { return "GitHub" }
func (g *GitHub) Host() string   { u, _ := url.Parse(g.Base); return u.Host }
func (g *GitHub) Gaps() []string {
	return []string{
		"the organization audit log (member and permission changes, settings, sign-ins): GitHub serves it by API only on Enterprise plans; a 403 or 404 here records that",
		"secret values and when they were last read: GitHub shows names and update times only",
		"web sign-ins and sessions of the people with access",
		"pushes and pull request events older than GitHub keeps them: the activity feed keeps 90 days, the events feed 90 days and at most 300 events, and events can arrive up to 6 hours late",
		"who someone is, beyond their GitHub login: logins not mapped to an operator are recorded only as a hash",
	}
}

func (g *GitHub) get(path string) (*Response, error) {
	return Get(g.HTTP, strings.TrimRight(g.Base, "/")+path, http.Header{"Authorization": {"Bearer " + g.Token},
		"Accept": {"application/vnd.github+json"}, "X-GitHub-Api-Version": {"2022-11-28"}})
}

// Collect snapshots each repo's keys, protection and secret names, lists Actions runs created
// since the cursor and keeps their log archives, and tries the org audit log.
func (g *GitHub) Collect(cursor any) (*Record, error) {
	c, _ := cursor.(map[string]any)
	rec := &Record{Source: g.Name(), System: g.System(), Summary: map[string]any{}}
	next := map[string]any{}
	logs := 0
	for _, repo := range g.Repos {
		sum := map[string]any{}
		for _, part := range []struct{ name, path string }{{"deploy_keys", "/keys"},
			{"protection", "/branches/main/protection"}, {"secret_names", "/actions/secrets"}} {
			r, err := g.get("/repos/" + repo + part.path)
			if err != nil {
				return rec, err
			}
			rec.Responses = append(rec.Responses, r)
			s, _ := entry.Int(r.Evidence["http_status"])
			switch {
			case s == http.StatusNotFound && part.name == "protection":
				sum[part.name] = "none"
			case !CertainOK(r):
				sum[part.name] = fmt.Sprintf("HTTP %d", s)
			case part.name == "deploy_keys":
				var keys []map[string]any
				json.Unmarshal(r.Body, &keys)
				var ks []any
				for _, k := range keys {
					ks = append(ks, map[string]any{"id": k["id"], "title": k["title"], "read_only": k["read_only"],
						"created_at": k["created_at"]})
				}
				sum[part.name] = ks
			case part.name == "secret_names":
				var out struct {
					Secrets []map[string]any `json:"secrets"`
				}
				json.Unmarshal(r.Body, &out)
				var ns []any
				for _, sct := range out.Secrets {
					ns = append(ns, map[string]any{"name": sct["name"], "updated_at": sct["updated_at"]})
				}
				sum[part.name] = ns
			default:
				sum[part.name] = "set"
			}
		}
		since := entry.Str(c[repo])
		if since == "" {
			since = time.Now().Add(-80 * 24 * time.Hour).UTC().Format(time.RFC3339) // GitHub keeps logs 90 days
		}
		r, err := g.get("/repos/" + repo + "/actions/runs?" + url.Values{"per_page": {"100"},
			"created": {">" + since}}.Encode())
		if err != nil {
			return rec, err
		}
		rec.Responses = append(rec.Responses, r)
		next[repo] = since
		var runs struct {
			Runs []map[string]any `json:"workflow_runs"`
		}
		if CertainOK(r) {
			json.Unmarshal(r.Body, &runs)
		}
		sort.SliceStable(runs.Runs, func(a, b int) bool {
			return entry.Str(runs.Runs[a]["created_at"]) < entry.Str(runs.Runs[b]["created_at"])
		})
		var rs []any
		for _, run := range runs.Runs {
			if run["status"] != "completed" {
				break // later runs wait until this one finishes, so the cursor never skips one
			}
			if g.MaxLogs > 0 && logs >= g.MaxLogs {
				break
			}
			id, _ := entry.Int(run["id"])
			lr, err := g.get(fmt.Sprintf("/repos/%s/actions/runs/%d/logs", repo, id))
			if err != nil {
				return rec, err
			}
			rec.Responses = append(rec.Responses, lr)
			logs++
			rs = append(rs, map[string]any{"id": run["id"], "workflow": run["name"], "event": run["event"],
				"head_sha": run["head_sha"], "conclusion": run["conclusion"], "created_at": run["created_at"],
				"log_archive_sha256": lr.Evidence["response_sha256"]})
			next[repo] = entry.Str(run["created_at"])
		}
		if rs == nil {
			rs = []any{}
		}
		sum["runs"] = rs
		act, err := g.activity(repo, c, next, rec)
		if err != nil {
			return rec, err
		}
		for k, v := range act {
			sum[k] = v
		}
		rec.Summary[repo] = sum
	}
	if g.Org != "" {
		r, err := g.get("/orgs/" + g.Org + "/audit-log?per_page=100")
		if err == nil {
			rec.Responses = append(rec.Responses, r)
			s, _ := entry.Int(r.Evidence["http_status"])
			rec.Summary["org_audit_log"] = fmt.Sprintf("HTTP %d", s)
		}
	}
	rec.Cursor = next
	return rec, nil
}

// Cloudflare collects the account audit log (v2): every change, and views, made in the account,
// including to the coeternal-cron Worker that triggers the office's scheduled work.
type Cloudflare struct {
	Base    string // https://api.cloudflare.com/client/v4
	Token   string // Audit Logs Read
	Account string
	HTTP    *http.Client
}

func (cf *Cloudflare) Name() string   { return "cloudflare" }
func (cf *Cloudflare) System() string { return "Cloudflare" }
func (cf *Cloudflare) Host() string   { u, _ := url.Parse(cf.Base); return u.Host }
func (cf *Cloudflare) Gaps() []string {
	return []string{
		"what the Worker did when it ran (dispatch results): those are in Workers logs, not the audit log, and in the GitHub runs it started",
		"changes older than the audit log's retention (about 30 days on this plan) when first collected",
	}
}

// Collect lists audit log entries between the cursor and now, oldest first.
func (cf *Cloudflare) Collect(cursor any) (*Record, error) {
	c, _ := cursor.(map[string]any)
	since := entry.Str(c["since"])
	if since == "" {
		since = time.Now().Add(-29 * 24 * time.Hour).UTC().Format(time.RFC3339)
	}
	before := time.Now().UTC().Format(time.RFC3339)
	rec := &Record{Source: cf.Name(), System: cf.System()}
	auth := http.Header{"Authorization": {"Bearer " + cf.Token}}
	var items []map[string]any
	cur := ""
	for page := 0; page < 20; page++ {
		q := url.Values{"since": {since}, "before": {before}, "direction": {"asc"}, "limit": {"1000"}}
		if cur != "" {
			q.Set("cursor", cur)
		}
		r, err := Get(cf.HTTP, strings.TrimRight(cf.Base, "/")+"/accounts/"+cf.Account+"/logs/audit?"+q.Encode(), auth)
		if err != nil {
			return rec, err
		}
		rec.Responses = append(rec.Responses, r)
		if !CertainOK(r) {
			return rec, Errorf(r)
		}
		var out struct {
			Result     []map[string]any `json:"result"`
			ResultInfo map[string]any   `json:"result_info"`
		}
		json.Unmarshal(r.Body, &out)
		items = append(items, out.Result...)
		cur = entry.Str(out.ResultInfo["cursor"])
		if cur == "" || len(out.Result) == 0 {
			break
		}
	}
	byType := map[string]any{}
	var changes []any
	for _, it := range items {
		act, _ := it["action"].(map[string]any)
		res, _ := it["resource"].(map[string]any)
		actor, _ := it["actor"].(map[string]any)
		k := entry.Str(res["product"]) + " " + entry.Str(act["type"])
		n, _ := byType[k].(float64)
		byType[k] = n + 1
		if t := entry.Str(act["type"]); t != "view" {
			changes = append(changes, map[string]any{"time": act["time"], "type": t, "result": act["result"],
				"product": res["product"], "resource_type": res["type"], "resource_id": res["id"],
				"actor_type": actor["type"], "actor_context": actor["context"], "actor_token_id": actor["token_id"]})
		}
	}
	if changes == nil {
		changes = []any{}
	}
	rec.Summary = map[string]any{"count": float64(len(items)), "by_product_and_type": byType, "changes": changes}
	rec.Cursor = map[string]any{"since": before}
	return rec, nil
}

func firstOf(m map[string]any, keys ...string) any {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			return v
		}
	}
	return nil
}
