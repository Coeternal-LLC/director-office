package collect

import (
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

// Recheck the preceding ten minutes for late vendor indexing. The previous
// cursor stores IDs, so the overlap does not inflate reported activity.
const overlap = 10 * time.Minute

func terminal(status string) bool {
	switch strings.ToLower(status) {
	case "completed", "succeeded", "failed", "cancelled", "canceled":
		return true
	}
	return false
}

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
		"Operations first reported more than ten minutes late may be absent. Previously observed nonterminal operations are revisited for up to 30 days.",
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
	recent := map[string]any{}
	next := map[string]any{"_recent": recent}
	rec.limit(40, 16<<20, 45*time.Second)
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
		head, err := time.Parse(time.RFC3339, since)
		if err != nil {
			return rec, errors.New("invalid operations cursor")
		}
		prior := object(object(c["_recent"])[id])
		floor := head.Add(-overlap)
		for _, v := range prior {
			old := object(v)
			at, err := time.Parse(time.RFC3339, entry.Str(old["at"]))
			if err != nil {
				return rec, errors.New("invalid operation boundary")
			}
			if !terminal(entry.Str(old["status"])) && at.Before(floor) {
				floor = at
			}
		}
		since = floor.Add(-time.Second).UTC().Format(time.RFC3339)
		type observed struct {
			at  time.Time
			op  map[string]any
			key string
		}
		var ops []observed
		seen := map[string]bool{}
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
				at, err := time.Parse(time.RFC3339, started)
				if err != nil || !isString(op["operation_type"]) || entry.Str(op["status"]) == "" {
					return rec, errors.New("invalid operation")
				}
				if at.Before(floor) {
					continue
				}
				key := entry.Str(op["correlation_id"])
				if key == "" {
					return rec, errors.New("operation missing correlation ID")
				}
				if seen[key] {
					return rec, errors.New("duplicate operation identifier")
				}
				seen[key] = true
				if at.After(head) {
					head = at
				}
				ops = append(ops, observed{at, op, key})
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
		sort.SliceStable(ops, func(a, b int) bool { return ops[a].at.Before(ops[b].at) })
		next[id] = head.UTC().Format(time.RFC3339Nano)
		list := []any{}
		window := map[string]any{}
		bound := head.Add(-overlap)
		for _, item := range ops {
			if !terminal(entry.Str(item.op["status"])) && item.at.Before(bound) {
				if item.at.Before(head.Add(-30 * 24 * time.Hour)) {
					rec.Issues = append(rec.Issues, "old operation unresolved")
					continue
				}
				bound = item.at
			}
		}
		for k, v := range prior {
			if !seen[k] && !terminal(entry.Str(object(v)["status"])) {
				rec.Issues = append(rec.Issues, "pending operation no longer listed")
				at, _ := time.Parse(time.RFC3339, entry.Str(object(v)["at"]))
				if !at.Before(head.Add(-30 * 24 * time.Hour)) {
					window[k] = v
					if at.Before(bound) {
						bound = at
					}
				}
			}
		}
		// A page can temporarily omit an operation. Preserve observed
		// terminal IDs inside the overlap until they age out.
		for k, v := range prior {
			at, _ := time.Parse(time.RFC3339, entry.Str(object(v)["at"]))
			if !at.Before(bound) {
				window[k] = v
			}
		}
		for _, item := range ops {
			op := item.op
			stamp := item.at.UTC().Format(time.RFC3339Nano)
			old := object(prior[item.key])
			if old != nil && old["at"] != stamp {
				return rec, errors.New("operation identity changed")
			}
			if old == nil || old["status"] != op["status"] {
				list = append(list, fields(op, "operation_type", "status", "started_at", "compose_hash", "correlation_id"))
			}
			if !item.at.Before(bound) {
				window[item.key] = map[string]any{"at": stamp, "status": op["status"]}
			}
		}
		if len(window) > 2000 {
			return rec, errors.New("too many outstanding operations")
		}
		recent[id] = window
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
		"Audit records first visible more than ten minutes late can be absent. Older cursors without IDs receive a one-second transition overlap.",
		"Large audit ranges are retried in smaller slices. Dense slices can shorten the overlap. A single over-budget second cannot be certified.",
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
	now := time.Now().UTC().Truncate(time.Second)
	until := now
	if hint := c["before"]; hint != nil {
		until, err = time.Parse(time.RFC3339, entry.Str(hint))
		if err != nil || !until.After(from) || until.After(now) {
			return rec, errors.New("invalid audit retry interval")
		}
	}
	if from.After(until) {
		return rec, errors.New("audit clock moved backwards")
	}
	// A legacy cursor has no ID history. Preserve its inclusive edge.
	old := object(c["recent"])
	normal := from.Add(-overlap - time.Second)
	begin := normal
	if old == nil {
		begin = from.Add(-time.Second)
	}
	if floor := c["floor"]; floor != nil {
		t, err := time.Parse(time.RFC3339, entry.Str(floor))
		if err != nil || !t.Before(from) {
			return rec, errors.New("invalid audit overlap")
		}
		if t.After(begin) {
			begin = t
		}
	}
	since = begin.UTC().Format(time.RFC3339)
	before := until.Format(time.RFC3339)
	// Retain partial fetch evidence, but neither count rows nor move
	// the coverage boundary until every page in a slice is verified.
	split := func() (*Record, error) {
		mid := from.Add(until.Sub(from) / 2).Truncate(time.Second)
		if len(rec.Issues) > 0 || !mid.After(from) {
			return rec, errors.New("audit slice cannot be subdivided")
		}
		next := map[string]any{"since": from.UTC().Format(time.RFC3339), "before": mid.UTC().Format(time.RFC3339)}
		if old != nil {
			next["recent"] = old
		}
		if mid.Sub(from) < overlap {
			next["floor"] = from.Add(-time.Second).UTC().Format(time.RFC3339)
		} else if begin.After(normal) {
			next["floor"] = since
		}
		rec.Cursor = next
		rec.Issues = append(rec.Issues, "audit budget reached, retrying a shorter slice")
		return rec, nil
	}
	recent := map[string]any{}
	for k, v := range old {
		stamp, err := time.Parse(time.RFC3339, entry.Str(v))
		if err != nil {
			return rec, errors.New("invalid audit boundary")
		}
		if !stamp.Before(until.Add(-overlap - time.Second)) {
			recent[k] = v
		}
	}
	seen := map[string]bool{}
	rec.limit(20, 16<<20, 45*time.Second)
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
			if errors.Is(err, exhausted) || !time.Now().Before(rec.budget.deadline) || r != nil && r.Evidence["truncated"] == true {
				return split()
			}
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
			key := entry.Str(item["id"])
			if key == "" {
				key, _ = jcs.Hash(item)
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			when, err := time.Parse(time.RFC3339, entry.Str(act["time"]))
			if err != nil {
				rec.Issues = append(rec.Issues, "unverified audit timestamp")
				when = until
			} else if when.Before(begin) || when.After(until) {
				return rec, errors.New("audit record outside requested interval")
			}
			if !when.Before(until.Add(-overlap - time.Second)) {
				recent[key] = when.UTC().Format(time.RFC3339Nano)
			}
			if old[key] == nil {
				items = append(items, item)
			}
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
		return split()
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
	next := map[string]any{"since": before, "recent": recent}
	// If retaining ten minutes of IDs is too expensive, retain the last
	// second and widen the overlap again as that boundary ages out.
	if len(recent) > 4000 {
		begin = until.Add(-time.Second)
		for id, stamp := range recent {
			when, _ := time.Parse(time.RFC3339, entry.Str(stamp))
			if when.Before(begin) {
				delete(recent, id)
			}
		}
		if len(recent) > 4000 {
			return split()
		}
	}
	if begin.After(until.Add(-overlap - time.Second)) {
		next["floor"] = begin.UTC().Format(time.RFC3339)
	}
	if next["floor"] != nil || c["floor"] != nil {
		rec.Issues = append(rec.Issues, "reduced audit overlap")
	}
	if until.Before(now) {
		rec.Issues = append(rec.Issues, "historical audit catch-up incomplete")
		// Grow again after a busy stretch so a tiny slice need not
		// become the maximum progress on every subsequent poll.
		if end := until.Add(2 * until.Sub(from)); end.Before(now) {
			next["before"] = end.UTC().Format(time.RFC3339)
		}
	}
	rec.Summary = map[string]any{"count": float64(len(items)), "by_product_and_type": byType, "changes": changes}
	rec.Cursor = next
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
