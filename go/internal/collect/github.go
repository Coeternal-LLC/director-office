package collect

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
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
	MaxLogs int // Maximum archives across all repos in a single run. Zero selects 20.
}

func (g *GitHub) Name() string   { return "github" }
func (g *GitHub) System() string { return "GitHub" }
func (g *GitHub) Host() string   { return host(g.Base) }
func (g *GitHub) Gaps() []string {
	return []string{
		"Classic main protection and effective rules on main are separate observations. Ruleset bypass actors and inactive rulesets are not checked.",
		"Only configured repositories and permissions visible to the scoped token are observed.",
		"Organization audit is limited to the latest page when available. Grant origins, secret values and website sessions are outside this collection.",
		"Workflow runs outside the window and later changes to already logged runs may be absent.",
		"Routine successful company-log monitors retain run metadata only. Unavailable or unfinished runs are marked as gaps after three observations.",
	}
}

func (g *GitHub) get(rec *Record, path string) (*Response, error) {
	return rec.fetch(g.HTTP, strings.TrimRight(g.Base, "/")+path, http.Header{
		"Authorization": {"Bearer " + g.Token}, "Accept": {"application/vnd.github+json"}, "X-GitHub-Api-Version": {"2022-11-28"}})
}

var crowded = errors.New("GitHub listing requires a shorter interval")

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
				if ok && count > 1000 && key == "workflow_runs" && page == 1 {
					return nil, crowded
				}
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
	var protection map[string]any
	if r != nil && r.Evidence["truncated"] == false {
		protection = object(r.data())
	}
	status, reported := protection["status"]
	switch {
	case err == nil && protection != nil && protection["message"] == nil:
		sum["protection"], sum["protection_observation"] = "set", "observed"
	case protection["message"] == "Branch not protected" && r.Evidence["http_status"] == float64(http.StatusNotFound) &&
		(!reported || status == "404") && protection["errors"] == nil:
		// GitHub also uses 404 to conceal inaccessible resources. Only
		// this explicit response establishes absence of classic protection.
		sum["protection"], sum["protection_observation"] = "none", "observed"
	default:
		sum["protection"], sum["protection_observation"] = "unknown", "unknown"
		if r != nil && r.Evidence["http_status"] == float64(http.StatusNotFound) {
			sum["protection_observation"] = "unprotected_or_inaccessible"
		}
		rec.Issues = append(rec.Issues, "classic main branch protection unconfirmed")
	}
	// A ruleset can apply even when classic protection is unavailable.
	// Keep rule parameters and repository or organization names private.
	rules, err := g.pages(rec, base+"/rules/branches/main", "")
	pullRequest := false
	for _, rule := range rules {
		if !isString(rule["type"]) {
			err = errors.New("invalid effective rule")
			break
		}
		pullRequest = pullRequest || rule["type"] == "pull_request"
	}
	if err == nil {
		sum["effective_rules"] = map[string]any{"count": float64(len(rules)), "pull_request": pullRequest}
	} else {
		sum["effective_rules"] = "unknown"
		rec.Issues = append(rec.Issues, "effective main branch rules unconfirmed")
	}
	return sum
}

// Narrow a crowded initial query to the oldest slice. Rescan its final
// timestamp inclusively. Refuse incomplete pagination and duplicate IDs.
func (g *GitHub) window(rec *Record, base, since string) ([]map[string]any, time.Time, error) {
	from, err := time.Parse(time.RFC3339, since)
	if err != nil {
		return nil, time.Time{}, err
	}
	var end time.Time
	filter := ">=" + since
	for span := 48 * time.Hour; ; span /= 2 {
		path := base + "/actions/runs?" + url.Values{"created": {filter}}.Encode()
		runs, err := g.pages(rec, path, "workflow_runs")
		if errors.Is(err, crowded) && span >= time.Minute {
			end = from.Add(span).UTC().Truncate(time.Second)
			if now := time.Now().UTC().Truncate(time.Second); end.After(now) {
				end = now
			}
			filter = since + ".." + end.Format(time.RFC3339)
			continue
		}
		if err != nil {
			return nil, time.Time{}, err
		}
		seen := map[int]bool{}
		for _, run := range runs {
			id, ok := entry.Int(run["id"])
			t, err := time.Parse(time.RFC3339, entry.Str(run["created_at"]))
			if !ok || id == 0 || seen[id] || entry.Str(run["status"]) == "" || err != nil || t.Before(from) || !end.IsZero() && t.After(end) {
				return nil, time.Time{}, errors.New("invalid or duplicate GitHub run")
			}
			run["created_at"] = t.UTC().Format(time.RFC3339Nano)
			seen[id] = true
		}
		sort.Slice(runs, func(i, j int) bool {
			a, _ := time.Parse(time.RFC3339, entry.Str(runs[i]["created_at"]))
			b, _ := time.Parse(time.RFC3339, entry.Str(runs[j]["created_at"]))
			if a.Equal(b) {
				return runs[i]["id"].(float64) < runs[j]["id"].(float64)
			}
			return a.Before(b)
		})
		return runs, end, nil
	}
}

func routine(repo string, r map[string]any) bool {
	if repo != "Coeternal-LLC/company-log" || r["head_branch"] != "main" || r["conclusion"] != "success" || (r["event"] != "schedule" && r["event"] != "workflow_dispatch") {
		return false
	}
	switch r["path"] {
	case ".github/workflows/health.yml", ".github/workflows/chain.yml", ".github/workflows/mirror.yml", ".github/workflows/compliance.yml":
		return true
	}
	return false
}

// Keep the oldest unresolved boundary and remember successful later runs.
// One absent archive therefore cannot suppress unrelated evidence.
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
	rec.limit(80, 32<<20, 60*time.Second)
	c := object(cursor)
	coverage, pending := map[string]any{}, map[string]any{}
	first, _ := entry.Int(c["_first"])
	next := map[string]any{"_covered": coverage, "_pending": pending, "_first": float64((first + 1) % len(g.Repos))}
	budget := g.MaxLogs
	if budget == 0 {
		budget = 20
	}
	saved := false
	seenRepo := map[string]bool{}
	for i := range g.Repos {
		repo := g.Repos[(first+i)%len(g.Repos)]
		if seenRepo[repo] {
			continue
		}
		seenRepo[repo] = true
		base := "/repos/" + repo
		sum := g.access(rec, base)
		rec.Summary[repo] = sum
		since := entry.Str(c[repo])
		if since == "" {
			since = time.Now().Add(-80 * 24 * time.Hour).UTC().Format(time.RFC3339)
		}
		oldIDs, _ := object(c["_covered"])[repo].([]any)
		attempts := object(object(c["_pending"])[repo])
		next[repo], coverage[repo], pending[repo] = since, oldIDs, attempts
		runs, end, err := g.window(rec, base, since)
		if err != nil {
			rec.Issues = append(rec.Issues, "workflow run listing incomplete")
			continue
		}
		covered := map[int]bool{}
		for _, v := range oldIDs {
			if id, ok := entry.Int(v); ok {
				covered[id] = true
			}
		}
		outstanding := map[string]any{}
		listed, gaps := []any{}, []any{}
		blocked := false
		metadata, failed := 0, 0
		for _, run := range runs {
			id, _ := entry.Int(run["id"])
			started := entry.Str(run["created_at"])
			if !covered[id] {
				var reason string
				switch {
				case run["status"] != "completed":
					reason = "unfinished"
				case routine(repo, run):
					metadata++
				case budget == 0:
					blocked = true
					continue
				default:
					r, err := g.get(rec, fmt.Sprintf("%s/actions/runs/%d/logs", base, id))
					if errors.Is(err, exhausted) {
						budget = 0
						blocked = true
						continue
					}
					if err != nil || !bytes.HasPrefix(r.Body, []byte("PK")) {
						reason = "archive unavailable"
						failed++
					} else {
						item := fields(run, "id", "event", "head_sha", "conclusion", "created_at")
						item["log_archive_sha256"] = r.Evidence["response_sha256"]
						listed = append(listed, item)
						budget--
					}
				}
				if reason != "" {
					key := strconv.Itoa(id)
					n, _ := entry.Int(attempts[key])
					gaps = append(gaps, map[string]any{"id": float64(id), "reason": reason, "retry": n < 2})
					if n < 2 {
						outstanding[key] = float64(n + 1)
						blocked = true
						continue
					}
				}
				covered[id] = true
			}
			if !blocked {
				since = started
			}
		}
		if len(gaps) > 0 || blocked {
			rec.Issues = append(rec.Issues, "pending, missing or deferred workflow evidence")
		}
		if !end.IsZero() {
			if !blocked {
				since = end.Format(time.RFC3339)
			}
			rec.Issues = append(rec.Issues, "historical workflow catch-up incomplete")
		}
		// Retain tie IDs and lookahead only, including the explicit gaps
		// that have exhausted retries. Archive counts never include them.
		edge, _ := time.Parse(time.RFC3339, since)
		ids := []any{}
		for _, run := range runs {
			id, _ := entry.Int(run["id"])
			at, _ := time.Parse(time.RFC3339, entry.Str(run["created_at"]))
			if covered[id] && !at.Before(edge) {
				ids = append(ids, float64(id))
			}
		}
		next[repo], coverage[repo], pending[repo] = since, ids, outstanding
		sum["runs"], sum["run_gaps"], sum["metadata_only"] = listed, gaps, float64(metadata)
		// Preserve a total failure when no access, listing progress or
		// archive was obtained. Partial successes commit their own cursor.
		if failed != len(runs) || len(runs) == 0 || sum["deploy_keys"] != "unknown" || sum["collaborators"] != "unknown" || sum["secret_names"] != "unknown" {
			saved = true
		}
	}
	if !saved {
		return rec, errors.New("no repository workflow evidence available")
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
