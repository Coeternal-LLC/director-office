package collect

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestGitHubDenseCatchup(t *testing.T) {
	const repo = "Coeternal-LLC/company-log"
	from := time.Now().UTC().Add(-4 * 24 * time.Hour).Truncate(time.Second)
	since, end := from.Format(time.RFC3339), from.Add(48*time.Hour).Format(time.RFC3339)
	g := GitHub{Base: "https://api.github.com", Repos: []string{repo}, HTTP: &http.Client{Transport: trip(func(r *http.Request) (*http.Response, error) {
		switch strings.TrimPrefix(r.URL.Path, "/repos/"+repo+"/") {
		case "keys", "collaborators", "rules/branches/main":
			return reply(200, "[]"), nil
		case "actions/secrets":
			return reply(200, `{"secrets":[]}`), nil
		case "branches/main/protection":
			return reply(200, "{}"), nil
		case "actions/runs":
			q := r.URL.Query()
			if q.Get("created") == ">="+since {
				return reply(200, `{"total_count":34560}`), nil
			}
			if q.Get("created") != since+".."+end {
				t.Fatal("wrong bounded search", q)
			}
			page, _ := strconv.Atoi(q.Get("page"))
			var runs []any
			for i := (page - 1) * 100; i < min(864, page*100); i++ {
				runs = append(runs, map[string]any{"id": i + 1, "created_at": from.Add(time.Duration(i) * 200 * time.Second).Format(time.RFC3339), "status": "completed", "conclusion": "success", "path": ".github/workflows/health.yml", "event": "workflow_dispatch", "head_branch": "main"})
			}
			return reply(200, string(mustJSON(t, map[string]any{"workflow_runs": runs, "total_count": 864}))), nil
		default:
			t.Fatalf("unexpected archive %v", r.URL.Path)
			return nil, nil
		}
	})}}
	rec, err := g.Collect(map[string]any{repo: since})
	if err != nil || object(rec.Cursor)[repo] != end || len(rec.Issues) == 0 || len(rec.Responses) != 15 || object(rec.Summary[repo])["metadata_only"] != 864.0 {
		t.Fatal("bounded catch-up failed", err, rec.Cursor, rec.Issues, len(rec.Responses))
	}
	t.Logf("34,560 initial runs, 864 metadata records over 48 hours in %d GETs", len(rec.Responses))
}

func TestGitHubGapAndPeer(t *testing.T) {
	at := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	downloaded := 0
	g := GitHub{Base: "https://api.github.com", Repos: []string{"o/bad", "o/good"}, MaxLogs: 1, HTTP: &http.Client{Transport: trip(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/repos/o/bad/actions/runs":
			return reply(503, "unavailable"), nil
		case "/repos/o/good/actions/runs":
			var runs []any
			for id, status := range []string{"queued", "completed", "completed", "completed"} {
				runs = append(runs, map[string]any{"id": id + 1, "created_at": at, "status": status})
			}
			return reply(200, string(mustJSON(t, map[string]any{"workflow_runs": runs}))), nil
		case "/repos/o/good/actions/runs/3/logs":
			return reply(200, strings.Repeat("x", MaxBody+1)), nil
		case "/repos/o/good/actions/runs/4/logs":
			downloaded++
			return reply(200, "PK archive"), nil
		default:
			return reply(404, "absent"), nil
		}
	})}}
	var cursor any
	for pass := 0; pass < 4; pass++ {
		rec, err := g.Collect(cursor)
		if err != nil || len(rec.Issues) == 0 {
			t.Fatal(err, rec.Issues)
		}
		summary := object(rec.Summary["o/good"])
		if runs := summary["runs"].([]any); (pass == 0 && (len(runs) != 1 || object(runs[0])["id"] != 4.0)) || (pass > 0 && len(runs) > 0) {
			t.Fatal(runs)
		}
		if pass < 3 {
			truncated := false
			for _, r := range rec.Responses {
				truncated = truncated || r.Evidence["truncated"] == true
			}
			gaps := summary["run_gaps"].([]any)
			if !truncated || len(gaps) != 3 || object(gaps[0])["retry"] != (pass < 2) {
				t.Fatal(gaps)
			}
		}
		cursor = rec.Cursor
	}
	if downloaded != 1 || object(cursor)["o/good"] != at {
		t.Fatal("lost progress or duplicate log", downloaded, cursor)
	}
}

func TestOpenRouterBoundedRetry(t *testing.T) {
	var ids []string
	for i := range 40 {
		ids = append(ids, fmt.Sprintf("gen-%d", i))
	}
	o := OpenRouter{Base: "https://openrouter.ai/api/v1", Calls: func(start int) ([]string, int) {
		if start == 0 {
			return ids, 80
		}
		if start != 81 {
			t.Fatal("wrong sequence", start)
		}
		return nil, 80
	}, HTTP: &http.Client{Transport: trip(func(r *http.Request) (*http.Response, error) {
		if d, ok := r.Context().Deadline(); !ok || time.Until(d) > 31*time.Second {
			t.Fatal("missing aggregate timeout")
		}
		id := r.URL.Query().Get("id")
		switch id {
		case "":
			return reply(200, `{"data":{"usage":4}}`), nil
		case "gen-0":
			return reply(404, "pending"), nil
		case "gen-1":
			return reply(500, "error"), nil
		}
		return reply(200, fmt.Sprintf(`{"data":{"id":%q,"total_cost":0.1}}`, id)), nil
	})}}
	var cursor any
	for i, expected := range []struct{ gets, got, pending, missing int }{{33, 30, 10, 0}, {11, 8, 2, 0}, {3, 0, 0, 2}, {1, 0, 0, 0}} {
		rec, err := o.Collect(cursor)
		g := object(rec.Summary["generations"])
		if err != nil || len(rec.Responses) != expected.gets || g["count"] != float64(expected.got) || len(g["pending"].([]any)) != expected.pending || len(g["unavailable"].([]any)) != expected.missing || (i < 3 && len(rec.Issues) == 0) {
			t.Fatalf("batch %d %v %v", i, err, g)
		}
		cursor = rec.Cursor
	}
}

func TestOpenRouterReadBudget(t *testing.T) {
	o := OpenRouter{Base: "https://openrouter.ai/api/v1", Calls: func(int) ([]string, int) { return []string{"a", "b"}, 2 }, HTTP: &http.Client{Transport: trip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/api/v1/key" {
			return reply(200, `{"data":{"usage":4}}`), nil
		}
		return reply(200, `{"data":{"id":"a","total_cost":1,"padding":"`+strings.Repeat("a", 4<<20)+`"}}`), nil
	})}}
	rec, err := o.Collect(nil)
	if err != nil || len(rec.Responses) != 2 || len(rec.Responses[1].Body) < 4<<20 || fmt.Sprint(object(rec.Cursor)["pending"]) != "[b]" {
		t.Fatal("read past byte budget or lost evidence", err, rec.Cursor)
	}
}

func TestPhalaTiedDelayedAndUpdated(t *testing.T) {
	base := time.Now().UTC().Add(-3 * time.Minute).Truncate(time.Second)
	at := base.Add(90 * time.Millisecond)
	op := func(id, status string, when time.Time) any {
		return map[string]any{"correlation_id": id, "started_at": when.Format(time.RFC3339Nano), "status": status, "operation_type": "power_on"}
	}
	items := []any{op("a", "completed", at), op("b", "running", base)}
	p := Phala{Base: "https://cloud-api.phala.com/api/v1", CVMs: []string{"app"}, HTTP: &http.Client{Transport: trip(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/operations") {
			return reply(200, string(mustJSON(t, map[string]any{"items": items}))), nil
		}
		return reply(200, `{"status":"running"}`), nil
	})}}
	var cursor any
	for i, n := range []int{2, 3, 0} {
		if i == 1 {
			items[1] = op("b", "completed", base)
			items = append(items, op("c", "completed", at), op("d", "completed", base.Add(-time.Minute)))
		}
		rec, err := p.Collect(cursor)
		if err != nil || object(rec.Cursor)["app"] != at.Format(time.RFC3339Nano) {
			t.Fatal(err, rec.Cursor)
		}
		ops := object(rec.Summary["app"])["operations"].([]any)
		if len(ops) != n || i == 0 && object(ops[0])["correlation_id"] != "b" {
			t.Fatal("missing or duplicate operations", ops)
		}
		cursor = rec.Cursor
	}
}

func TestCloudflareLateAuditDedup(t *testing.T) {
	when := time.Now().UTC().Add(-3 * time.Minute)
	action := func(id string) any {
		return map[string]any{"id": id, "action": map[string]any{"time": when.Format(time.RFC3339), "type": "update"}}
	}
	rows := []any{action("first")}
	cf := Cloudflare{Base: "https://api.cloudflare.com/client/v4", Account: "acc", HTTP: &http.Client{Transport: trip(func(r *http.Request) (*http.Response, error) {
		since, err := time.Parse(time.RFC3339, r.URL.Query().Get("since"))
		if err != nil || !since.Before(when) {
			t.Fatal("no overlap", since)
		}
		return reply(200, string(mustJSON(t, map[string]any{"result": rows, "result_info": map[string]any{}}))), nil
	})}}
	var cursor any
	for i, want := range []float64{1, 1, 0} {
		if i == 1 {
			rows = append(rows, action("second"), action("second"))
		}
		rec, err := cf.Collect(cursor)
		if err != nil || rec.Summary["count"] != want {
			t.Fatal(err, rec.Summary)
		}
		cursor = rec.Cursor
	}
}

func TestOpenRouterRebuildLegacyQueue(t *testing.T) {
	ids := make([]any, 301)
	for i := range ids {
		ids[i] = fmt.Sprintf("gen-%d", i)
	}
	seen := map[string]bool{}
	o := OpenRouter{Base: "https://openrouter.ai/api/v1", Calls: func(start int) ([]string, int) {
		var fresh []string
		for _, id := range ids[start:] {
			if !seen[id.(string)] {
				fresh = append(fresh, id.(string))
			}
		}
		return fresh, len(ids) - 1
	}, HTTP: &http.Client{Transport: trip(func(r *http.Request) (*http.Response, error) {
		id := r.URL.Query().Get("id")
		if id == "" {
			return reply(200, `{"data":{"usage":301}}`), nil
		}
		return reply(200, fmt.Sprintf(`{"data":{"id":%q,"total_cost":1}}`, id)), nil
	})}}
	var cur any = map[string]any{"pending": ids, "through_seq": 300.0}
	for range 10 {
		rec, err := o.Collect(cur)
		if err != nil || len(rec.Responses) > 33 || len(object(rec.Cursor)["pending"].([]any)) > 256 {
			t.Fatal("unbounded batch or invalid cursor", err)
		}
		calls := object(rec.Summary["generations"])["calls"].([]any)
		for _, call := range calls {
			id := object(call)["id"].(string)
			if seen[id] {
				t.Fatal("duplicate charge", id)
			}
			seen[id] = true
		}
		cur = rec.Cursor
	}
	if len(seen) != 301 || object(cur)["through_seq"] != 300.0 {
		t.Fatal("lost generation", len(seen), cur)
	}
}

func TestCloudflareBusyInterval(t *testing.T) {
	// One result per page. After a complete pass an overlapping next slice
	// includes the boundary events again, including two with equal timestamps.
	now := time.Now().UTC().Truncate(time.Second)
	start := now.Add(-2 * time.Hour)
	const count = 32
	cf := Cloudflare{Base: "https://api.cloudflare.com/client/v4", Account: "acc", HTTP: &http.Client{Transport: trip(func(r *http.Request) (*http.Response, error) {
		q := r.URL.Query()
		low, _ := time.Parse(time.RFC3339, q.Get("since"))
		high, _ := time.Parse(time.RFC3339, q.Get("before"))
		var rows []any
		for i := range count {
			at := start.Add(time.Duration(i/2+1) * 7 * time.Minute)
			if at.After(low) && at.Before(high) {
				rows = append(rows, map[string]any{"id": fmt.Sprint(i), "action": map[string]any{"type": "update", "time": at.Format(time.RFC3339)}, "resource": map[string]any{"id": fmt.Sprint(i)}})
			}
		}
		i, _ := strconv.Atoi(q.Get("cursor"))
		info := map[string]any{}
		if len(rows) > i+1 {
			info["cursor"] = strconv.Itoa(i + 1)
		}
		return reply(200, string(mustJSON(t, map[string]any{"result": rows[i:min(i+1, len(rows))], "result_info": info}))), nil
	})}}
	var cursor any = map[string]any{"since": start.Format(time.RFC3339)}
	got := map[any]bool{}
	for i := range 4 {
		rec, err := cf.Collect(cursor)
		if err != nil || len(rec.Responses) > 20 {
			t.Fatal(err)
		}
		cursor = rec.Cursor
		if i == 0 {
			if len(rec.Responses) != 20 || len(rec.Issues) == 0 || rec.Summary != nil || object(cursor)["since"] != start.Format(time.RFC3339) || object(cursor)["before"] == nil {
				t.Fatal("partial pass claimed coverage or lost evidence", cursor)
			}
			continue
		}
		changes, _ := rec.Summary["changes"].([]any)
		for _, change := range changes {
			id := object(change)["resource_id"]
			if got[id] {
				t.Fatal("counted duplicate", id)
			}
			got[id] = true
		}
	}
	if len(got) != count || object(cursor)["before"] != nil {
		t.Fatal("lost coverage", len(got), cursor)
	}
}

func TestCloudflareRetryBounds(t *testing.T) {
	start := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	since := start.Format(time.RFC3339)
	hits := 0
	cf := Cloudflare{Base: "https://api.cloudflare.com/client/v4", Account: "acc", HTTP: &http.Client{Transport: trip(func(r *http.Request) (*http.Response, error) {
		hits++
		if hits > 1 {
			return reply(200, `{"result":[{"id":"foreign","action":{"type":"view","time":"2000-01-01T00:00:00Z"}}],"result_info":{}}`), nil
		}
		return reply(200, strings.Repeat("a", MaxBody+1)), nil
	})}}
	for _, c := range []map[string]any{{"since": since, "before": since}, {"since": since, "floor": since}, {"since": since, "before": start.Add(4 * time.Hour).Format(time.RFC3339)}} {
		if rec, err := cf.Collect(c); err == nil || rec.Cursor != nil || hits != 0 {
			t.Fatal("accepted invalid interval", c)
		}
	}
	rec, err := cf.Collect(map[string]any{"since": since})
	if err != nil || len(rec.Responses) != 1 || rec.Responses[0].Evidence["truncated"] != true || rec.Summary != nil || object(rec.Cursor)["since"] != since || object(rec.Cursor)["before"] == nil {
		t.Fatal("advanced over truncated evidence", rec.Cursor, err)
	}
	if next, err := cf.Collect(rec.Cursor); err == nil || next.Cursor != nil || hits != 2 {
		t.Fatal("accepted out-of-window evidence")
	}
}
