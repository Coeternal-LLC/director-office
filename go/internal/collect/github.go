package collect

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
)

// GitHub archives repository access observations and Actions log archives.
// Secret names, key titles, user identities and workflow names stay private.
type GitHub struct {
	Base    string
	Token   string
	Org     string
	Repos   []string
	HTTP    *http.Client
	MaxLogs int // Maximum archives across all repos in a single run. Zero means no separate cap.
}

func (g *GitHub) Name() string   { return "github" }
func (g *GitHub) System() string { return "GitHub" }
func (g *GitHub) Host() string   { return host(g.Base) }
func (g *GitHub) Gaps() []string {
	return []string{
		"Only configured repositories and permissions visible to the scoped token are observed.",
		"Organization audit is limited to the latest page when available. Grant origins, secret values and website sessions are outside this collection.",
		"Workflow runs outside the window and later changes to already logged runs may be absent.",
	}
}

func (g *GitHub) get(rec *Record, path string) (*Response, error) {
	return rec.fetch(g.HTTP, strings.TrimRight(g.Base, "/")+path, http.Header{
		"Authorization": {"Bearer " + g.Token}, "Accept": {"application/vnd.github+json"}, "X-GitHub-Api-Version": {"2022-11-28"}})
}

func (g *GitHub) pages(rec *Record, path, key string) ([]map[string]any, error) {
	var rows []map[string]any
	expected := -1
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	for page := 1; page <= 10; page++ {
		r, err := g.get(rec, fmt.Sprintf("%s%sper_page=100&page=%d", path, sep, page))
		if err != nil {
			return nil, err
		}
		data := r.data()
		if key != "" {
			m := object(data)
			if v, exists := m["total_count"]; exists {
				count, ok := entry.Int(v)
				if !ok || count > 1000 || (expected >= 0 && count != expected) {
					return nil, errors.New("invalid or moving GitHub listing")
				}
				expected = count
			}
			data = m[key]
		}
		batch, ok := data.([]any)
		if !ok || len(batch) > 100 {
			return nil, errors.New("invalid GitHub batch")
		}
		for _, item := range batch {
			m := object(item)
			if m == nil {
				return nil, errors.New("invalid GitHub row")
			}
			rows = append(rows, m)
		}
		if len(batch) < 100 || len(rows) == expected {
			if expected >= 0 && expected != len(rows) {
				return nil, errors.New("incomplete GitHub listing")
			}
			return rows, nil
		}
	}
	return nil, errors.New("incomplete GitHub pages")
}

func accessCounts(name string, rows []map[string]any) (map[string]any, error) {
	counts := map[string]any{"count": float64(len(rows))}
	switch name {
	case "deploy_keys":
		write := 0
		for _, key := range rows {
			ro, ok := key["read_only"].(bool)
			if !ok {
				return nil, errors.New("invalid deploy key")
			}
			if !ro {
				write++
			}
		}
		counts["write"] = float64(write)
	case "collaborators":
		seen := map[int]bool{}
		writers, admins := 0, 0
		for _, user := range rows {
			id, ok := entry.Int(user["id"])
			perms := object(user["permissions"])
			push, hasPush := perms["push"].(bool)
			admin, hasAdmin := perms["admin"].(bool)
			if !ok || seen[id] || !isString(user["login"]) || !hasPush || !hasAdmin {
				return nil, errors.New("invalid or duplicate collaborator")
			}
			seen[id] = true
			if push {
				writers++
			}
			if admin {
				admins++
			}
		}
		counts["push"], counts["admin"] = float64(writers), float64(admins)
	}
	return counts, nil
}

func (g *GitHub) access(rec *Record, base string) map[string]any {
	sum := map[string]any{}
	for _, part := range []struct{ name, path, key string }{
		{"deploy_keys", "/keys", ""},
		{"secret_names", "/actions/secrets", "secrets"},
		{"collaborators", "/collaborators", ""},
	} {
		rows, err := g.pages(rec, base+part.path, part.key)
		if err == nil {
			sum[part.name], err = accessCounts(part.name, rows)
		}
		if err != nil {
			sum[part.name] = "unknown"
			rec.Issues = append(rec.Issues, part.name)
		}
	}
	r, err := g.get(rec, base+"/branches/main/protection")
	if err == nil && object(r.data()) != nil {
		sum["protection"], sum["protection_observation"] = "set", "observed"
	} else {
		sum["protection"], sum["protection_observation"] = "unknown", "unknown"
		if r != nil && r.Evidence["http_status"] == float64(http.StatusNotFound) {
			// Preserve the old field, but make its ambiguity explicit.
			sum["protection"], sum["protection_observation"] = "none", "unprotected_or_inaccessible"
		}
		rec.Issues = append(rec.Issues, "main branch protection unconfirmed")
	}
	return sum
}

// Collect uses an inclusive boundary and tracks every already archived run
// at that boundary. A log cap or pending run must never skip a tied timestamp.
func (g *GitHub) Collect(cursor any) (*Record, error) {
	rec := &Record{Source: g.Name(), System: g.System(), Summary: map[string]any{}}
	if (!LocalFixture(g.Base) && !endpoint(g.Base, "api.github.com", "")) || len(g.Repos) == 0 || g.Org != "" && !component(g.Org) || g.MaxLogs < 0 {
		return rec, errors.New("invalid GitHub scope")
	}
	for _, repo := range g.Repos {
		owner, name, _ := strings.Cut(repo, "/")
		if !component(owner) || !component(name) {
			return rec, errors.New("invalid repository")
		}
	}
	c := object(cursor)
	coverage := map[string]any{}
	next := map[string]any{"_covered": coverage}
	logs := 0
	for _, repo := range g.Repos {
		base := "/repos/" + repo
		sum := g.access(rec, base)
		rec.Summary[repo] = sum
		since := entry.Str(c[repo])
		if since == "" {
			since = time.Now().Add(-80 * 24 * time.Hour).UTC().Format(time.RFC3339)
		}
		covered := map[int]bool{}
		ids, _ := object(c["_covered"])[repo].([]any)
		for _, v := range ids {
			if id, ok := entry.Int(v); ok {
				covered[id] = true
			}
		}
		path := base + "/actions/runs?" + url.Values{"created": {">=" + since}}.Encode()
		runs, err := g.pages(rec, path, "workflow_runs")
		if err != nil {
			return rec, err
		}
		seen := map[int]bool{}
		for _, run := range runs {
			id, ok := entry.Int(run["id"])
			_, err := time.Parse(time.RFC3339, entry.Str(run["created_at"]))
			if !ok || seen[id] || !isString(run["status"]) || err != nil {
				return rec, errors.New("invalid or duplicate GitHub run")
			}
			seen[id] = true
		}
		sort.Slice(runs, func(i, j int) bool {
			a, b := runs[i], runs[j]
			if a["created_at"] == b["created_at"] {
				return a["id"].(float64) < b["id"].(float64)
			}
			return entry.Str(a["created_at"]) < entry.Str(b["created_at"])
		})
		listed := []any{}
		for _, run := range runs {
			id, _ := entry.Int(run["id"])
			started := entry.Str(run["created_at"])
			if started == since && covered[id] {
				continue
			}
			if run["status"] != "completed" || g.MaxLogs > 0 && logs >= g.MaxLogs {
				rec.Issues = append(rec.Issues, "run pending or log limit reached")
				break
			}
			r, err := g.get(rec, fmt.Sprintf("%s/actions/runs/%d/logs", base, id))
			if err != nil {
				return rec, err
			}
			if !bytes.HasPrefix(r.Body, []byte("PK")) {
				return rec, errors.New("missing GitHub ZIP log archive")
			}
			item := fields(run, "id", "event", "head_sha", "conclusion", "created_at")
			item["log_archive_sha256"] = r.Evidence["response_sha256"]
			logs++
			listed = append(listed, item)
			if started != since {
				clear(covered)
				since = started
			}
			covered[id] = true
		}
		ordered := make([]int, 0, len(covered))
		for id := range covered {
			ordered = append(ordered, id)
		}
		sort.Ints(ordered)
		ids = make([]any, 0, len(ordered))
		for _, id := range ordered {
			ids = append(ids, float64(id))
		}
		next[repo], coverage[repo] = since, ids
		sum["runs"] = listed
	}
	if g.Org != "" {
		status := "unavailable"
		r, err := g.get(rec, "/orgs/"+g.Org+"/audit-log?per_page=100")
		if r != nil {
			status = fmt.Sprintf("HTTP %v", r.Evidence["http_status"])
		}
		complete := false
		if err == nil {
			rows, ok := r.data().([]any)
			complete = ok && len(rows) < 100
		}
		if !complete {
			rec.Issues = append(rec.Issues, "organization audit unavailable or first page only")
		}
		rec.Summary["org_audit_log"] = status
	}
	rec.Cursor = next
	return rec, nil
}
