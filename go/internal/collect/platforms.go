package collect

import (
	"errors"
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
	Header string // X-API-Key (default), case insensitive
	CVMs   []string
	HTTP   *http.Client
}

func (p *Phala) Name() string   { return "phala" }
func (p *Phala) System() string { return "Phala Cloud" }
func (p *Phala) Host() string   { return host(p.Base) }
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
	if (!LocalFixture(p.Base) && !endpoint(p.Base, "cloud-api.phala.com", "/api/v1")) ||
		(p.Header != "" && !strings.EqualFold(p.Header, "X-API-Key")) || len(p.CVMs) == 0 {
		return rec, errors.New("invalid Phala scope")
	}
	for _, id := range p.CVMs {
		if !component(id) {
			return rec, errors.New("invalid machine identifier")
		}
	}
	next := map[string]any{}
	base := strings.TrimRight(p.Base, "/")
	for _, id := range p.CVMs {
		path := base + "/cvms/" + url.PathEscape(id)
		r, err := rec.fetch(p.HTTP, path, p.auth())
		if err != nil {
			return rec, err
		}
		cvm := object(r.data())
		if !isString(cvm["status"]) {
			return rec, errors.New("missing machine status")
		}
		since := entry.Str(c[id])
		if since == "" {
			since = time.Now().Add(-30 * 24 * time.Hour).UTC().Format(time.RFC3339)
		}
		var ops []map[string]any
		cur := ""
		pages := map[string]bool{}
		for range 10 {
			q := url.Values{"limit": {"200"}, "start_time": {since}}
			if cur != "" {
				q.Set("cursor", cur)
			}
			response, err := rec.fetch(p.HTTP, path+"/operations?"+q.Encode(), p.auth())
			if err != nil {
				return rec, err
			}
			out := object(response.data())
			items, ok := out["items"].([]any)
			if !ok {
				return rec, errors.New("missing operations")
			}
			for _, item := range items {
				op := object(item)
				started := entry.Str(op["started_at"])
				if _, err := time.Parse(time.RFC3339, started); err != nil || !isString(op["operation_type"]) || !isString(op["status"]) {
					return rec, errors.New("invalid operation")
				}
				if started > since {
					ops = append(ops, op)
				}
			}
			if v := out["next_cursor"]; v != nil && !isString(v) {
				return rec, errors.New("invalid operations cursor")
			}
			cur = entry.Str(out["next_cursor"])
			if cur == "" {
				break
			}
			if pages[cur] {
				return rec, errors.New("repeated operations cursor")
			}
			pages[cur] = true
		}
		if cur != "" {
			return rec, errors.New("incomplete operations pages")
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
			"operations": list, "settings": fields(cvm, "vcpu", "memory", "disk_size", "enabled_ssh_access", "public_sysinfo", "public_logs", "managed_env")}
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
func (cf *Cloudflare) Host() string   { return host(cf.Base) }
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
	rec := &Record{Source: cf.Name(), System: cf.System()}
	if !component(cf.Account) || (!LocalFixture(cf.Base) && !endpoint(cf.Base, "api.cloudflare.com", "/client/v4")) {
		return rec, errors.New("invalid Cloudflare scope")
	}
	from, err := time.Parse(time.RFC3339, since)
	if err != nil {
		return rec, errors.New("invalid audit timestamp")
	}
	// Both bounds are strict. Overlap one second to cover boundary events.
	since = from.UTC().Add(-time.Second).Format(time.RFC3339)
	before := time.Now().UTC().Format(time.RFC3339)
	auth := http.Header{"Authorization": {"Bearer " + cf.Token}}
	path := strings.TrimRight(cf.Base, "/") + "/accounts/" + cf.Account + "/logs/audit"
	var items []map[string]any
	cur := ""
	pages := map[string]bool{}
	for range 20 {
		q := url.Values{"since": {since}, "before": {before}, "direction": {"asc"}, "limit": {"1000"}}
		if cur != "" {
			q.Set("cursor", cur)
		}
		r, err := rec.fetch(cf.HTTP, path+"?"+q.Encode(), auth)
		if err != nil {
			return rec, err
		}
		out := object(r.data())
		info := object(out["result_info"])
		if success, ok := out["success"]; (ok && success != true) || info == nil || (info["cursor"] != nil && !isString(info["cursor"])) {
			return rec, errors.New("invalid audit response")
		}
		batch, ok := out["result"].([]any)
		if !ok {
			return rec, errors.New("missing audit records")
		}
		for _, v := range batch {
			item := object(v)
			act := object(item["action"])
			if !isString(act["type"]) || !isString(act["time"]) {
				return rec, errors.New("malformed audit record")
			}
			items = append(items, item)
		}
		cur = entry.Str(info["cursor"])
		if cur == "" {
			break
		}
		if len(batch) == 0 || pages[cur] {
			return rec, errors.New("empty or repeated audit page")
		}
		pages[cur] = true
	}
	if cur != "" {
		return rec, errors.New("incomplete audit pages")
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
