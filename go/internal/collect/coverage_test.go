package collect

import (
	"bytes"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestCollectorOriginsAndScope(t *testing.T) {
	hc := &http.Client{Transport: trip(func(*http.Request) (*http.Response, error) { t.Fatal("out-of-scope network request"); return nil, nil })}
	for _, base := range []string{
		"https://openrouter.ai.invalid/api/v1",
		"https://openrouter.ai:8443/api/v1",
		"https://openrouter.ai/api/v1?q",
		"https://openrouter.ai/api/v1#",
		"https://u:pass@openrouter.ai/api/v1",
		"https://openrouter.ai/api/v1/other",
		"http://openrouter.ai/api/v1",
		"http://127.0.0.1:8000/other",
		"https://broken%/",
	} {
		if IsOpenRouter(base) || LocalFixture(base) {
			t.Fatal("untrusted generation origin")
		}
		if _, err := (&OpenRouter{HTTP: hc, Base: base}).Collect(nil); err == nil {
			t.Fatal("untrusted OpenRouter origin accepted")
		}
	}
	if !IsOpenRouter("https://openrouter.ai/api/v1/") {
		t.Fatal("valid OpenRouter base refused")
	}
	for _, src := range []Source{
		&Phala{Base: "https://cloud-api.phala.com/api/v1", CVMs: []string{"a", "../x"}, HTTP: hc},
		&Phala{Base: "https://cloud-api.phala.com/api/v1", Header: "Host", CVMs: []string{"a"}, HTTP: hc},
		&GitHub{Base: "https://api.github.com", Repos: []string{"o/r", "../r"}, HTTP: hc},
		&GitHub{Base: "https://api.github.com", Repos: []string{"o/r"}, Org: "a/b", HTTP: hc},
		&Cloudflare{Base: "https://api.cloudflare.com/client/v4", Account: "../private", HTTP: hc},
		&Cloudflare{Base: "https://api.cloudflare.com/other", Account: "a", HTTP: hc},
	} {
		if _, err := src.Collect(nil); err == nil {
			t.Fatal("invalid vendor scope accepted")
		}
	}
}

func TestGitHubPrivateAccessAndTiedRunResume(t *testing.T) {
	const at = "2026-12-22T12:00:00Z"
	var archives []string
	hc := &http.Client{Transport: trip(func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("Authorization") != "Bearer fixture" {
			t.Fatal("missing access token")
		}
		var body string
		path := strings.TrimPrefix(r.URL.Path, "/repos/o/r/")
		switch path {
		case "keys":
			body = `[{"read_only":false,"title":"private-key-title"}]`
		case "actions/secrets":
			body = `{"secrets":[{"name":"private-secret-name"}]}`
		case "rules/branches/main":
			body = "[]"
		case "branches/main/protection":
			body = `{"required_status_checks":{}}`
		case "collaborators":
			from, through := 1, 100
			if r.URL.Query().Get("page") == "2" {
				from, through = 101, 101
			}
			users := []any{}
			for i := from; i <= through; i++ {
				users = append(users, map[string]any{"id": i, "login": fmt.Sprintf("private-%d", i), "permissions": map[string]bool{"push": i == 101, "admin": false}})
			}
			body = string(mustJSON(t, users))
		case "actions/runs":
			if r.URL.Query().Get("created") != ">="+at {
				t.Fatal("cursor boundary is not inclusive")
			}
			body = `{"total_count":2,"workflow_runs":[
              {"id":2,"name":"private-workflow","created_at":"2026-12-22T12:00:00Z","status":"completed"},
              {"id":1,"created_at":"2026-12-22T12:00:00Z","status":"completed"}]}`
		case "actions/runs/1/logs", "actions/runs/2/logs":
			body = "PK private-log"
			archives = append(archives, path)
		default:
			t.Fatal("unexpected GitHub request")
		}
		return reply(200, body), nil
	})}
	src := GitHub{Base: "https://api.github.com", Token: "fixture", Repos: []string{"o/r"}, HTTP: hc, MaxLogs: 1}
	var cur any = map[string]any{"o/r": at}
	for i := 0; i < 3; i++ {
		rec, err := src.Collect(cur)
		if err != nil || (i == 0) != (len(rec.Issues) > 0) {
			t.Fatalf("iteration %d: %v %v", i, err, rec.Issues)
		}
		if bytes.Contains(mustJSON(t, rec.Summary), []byte("private-")) {
			t.Fatal("identity, key, or log in public summary")
		}
		sum := object(rec.Summary["o/r"])
		if !reflect.DeepEqual(sum["collaborators"], map[string]any{"count": 101.0, "push": 1.0, "admin": 0.0}) ||
			object(sum["deploy_keys"])["write"] != 1.0 || object(sum["secret_names"])["count"] != 1.0 {
			t.Fatal("wrong access counts")
		}
		runs := sum["runs"].([]any)
		if i < 2 && (len(runs) != 1 || object(runs[0])["id"] != float64(i+1)) || i == 2 && len(runs) != 0 {
			t.Fatal("tied timestamp skipped or duplicated")
		}
		cur = rec.Cursor
	}
	if !reflect.DeepEqual(archives, []string{"actions/runs/1/logs", "actions/runs/2/logs"}) {
		t.Fatal("log downloaded twice")
	}
}

func TestGitHubFailureLeavesCursor(t *testing.T) {
	for _, bad := range []string{"non-archive", "missing", "incomplete", "duplicate"} {
		hc := &http.Client{Transport: trip(func(r *http.Request) (*http.Response, error) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/actions/runs"):
				run := `{"id":1,"created_at":"2026-12-22T12:00:00Z","status":"completed"}`
				count := 1
				if bad == "duplicate" {
					run += "," + run
				}
				if bad == "incomplete" || bad == "duplicate" {
					count = 2
				}
				return reply(200, fmt.Sprintf(`{"total_count":%d,"workflow_runs":[%s]}`, count, run)), nil
			case strings.HasSuffix(r.URL.Path, "/logs"):
				if bad == "non-archive" {
					return reply(200, "private-error"), nil
				}
				if bad != "missing" {
					t.Fatal("attempted to archive an invalid listing")
				}
			}
			return reply(404, "private-error"), nil
		})}
		g := GitHub{Base: "https://api.github.com", Repos: []string{"o/r"}, HTTP: hc}
		rec, err := g.Collect(nil)
		if err == nil || rec.Cursor != nil || object(rec.Summary["o/r"])["protection_observation"] != "unprotected_or_inaccessible" ||
			strings.Contains(err.Error(), "private-error") {
			t.Fatalf("bad GitHub response advanced or leaked: %s", bad)
		}
	}
}

func TestFailedPaginationDoesNotAdvance(t *testing.T) {
	for _, mode := range []string{"repeat", "limit", "bad"} {
		next := 0
		hc := &http.Client{Transport: trip(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/api/v1/cvms/a" {
				return reply(200, `{"status":"running","public_logs":false}`), nil
			}
			next++
			cursor := "same"
			if mode == "limit" {
				cursor = fmt.Sprint(next)
			}
			if mode == "bad" {
				return reply(200, `{"result":[],"result_info":{},"success":false,"items":[{}]}`), nil
			}
			if strings.HasSuffix(r.URL.Path, "/operations") {
				return reply(200, fmt.Sprintf(`{"items":[],"next_cursor":%q}`, cursor)), nil
			}
			if r.URL.Query().Get("since") != "2026-12-21T23:59:59Z" {
				t.Fatal("audit boundary omitted")
			}
			return reply(200, fmt.Sprintf(`{"result":[{"action":{"time":"t","type":"view"}}],"result_info":{"cursor":%q}}`, cursor)), nil
		})}
		for _, src := range []Source{
			&Cloudflare{Base: "https://api.cloudflare.com/client/v4", Account: "acct", HTTP: hc},
			&Phala{Base: "https://cloud-api.phala.com/api/v1", CVMs: []string{"a"}, HTTP: hc},
		} {
			rec, err := src.Collect(map[string]any{"since": "2026-12-22T00:00:00Z"})
			if err == nil || rec.Cursor != nil || len(rec.Responses) > 20 {
				t.Fatal("bad pages advanced cursor or exceeded cap")
			}
		}
	}
}

func TestOpenRouterCallIdentityUsageAndPending(t *testing.T) {
	for _, mode := range []string{"pending", "duplicate", "wrong-id", "missing-usage", "missing-cost", "bad-identifier"} {
		hc := &http.Client{Transport: trip(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/api/v1/key" {
				if mode == "duplicate" {
					return reply(200, `{"data":{"usage":1,"usage":2}}`), nil
				}
				if mode == "missing-usage" {
					return reply(200, `{"data":{}}`), nil
				}
				return reply(200, `{"data":{"usage":5}}`), nil
			}
			if mode == "wrong-id" {
				return reply(200, `{"data":{"id":"gen-b","total_cost":0.02}}`), nil
			}
			if mode == "missing-cost" {
				return reply(200, `{"data":{"id":"gen-a"}}`), nil
			}
			if r.URL.Query().Get("id") == "gen-b" {
				return reply(404, "pending"), nil
			}
			return reply(200, `{"data":{"id":"gen-a","total_cost":0.02,"tokens_prompt":11,"tokens_completion":25,"native_tokens_cached":3}}`), nil
		})}
		or := OpenRouter{Base: "https://openrouter.ai/api/v1", HTTP: hc, Calls: func(from int) ([]string, int) {
			if mode == "bad-identifier" {
				return []string{"bad?id"}, 12
			}
			return []string{"gen-a", "gen-a", "gen-b"}, 12
		}}
		rec, err := or.Collect(nil)
		if mode != "pending" {
			if err == nil || rec.Cursor != nil {
				t.Fatalf("accepted %s", mode)
			}
			continue
		}
		if err != nil || len(rec.Issues) != 1 || len(rec.Responses) != 3 {
			t.Fatal("wrong generation coverage")
		}
		g := object(rec.Summary["generations"])
		usage := object(object(g["calls"].([]any)[0])["usage"])
		if g["total_cost"] != 0.02 || g["count"] != 1.0 || usage["native_tokens_cached"] != 3.0 || !reflect.DeepEqual(object(rec.Cursor)["pending"], []any{"gen-b"}) {
			t.Fatal("missing cost, usage, or pending cursor")
		}
	}
}

func TestEffectiveMainRules(t *testing.T) {
	for _, tc := range []struct {
		classic, rules int
		data           string
		wantPR         bool
	}{
		{404, 200, `[{"type":"pull_request","ruleset_source":"private-org"}]`, true},
		{200, 200, "[]", false}, {404, 200, "[]", false}, {403, 403, "{}", false}, {200, 200, "[{}]", false},
	} {
		g := GitHub{Base: "https://api.github.com", HTTP: &http.Client{Transport: trip(func(r *http.Request) (*http.Response, error) {
			switch strings.TrimPrefix(r.URL.Path, "/repos/o/r/") {
			case "actions/secrets":
				return reply(200, `{"secrets":[]}`), nil
			case "branches/main/protection":
				return reply(tc.classic, "{}"), nil
			case "rules/branches/main":
				return reply(tc.rules, tc.data), nil
			default:
				return reply(200, "[]"), nil
			}
		})}}
		rec := new(Record)
		summary := g.access(rec, "/repos/o/r")
		effective := object(summary["effective_rules"])
		if (summary["protection"] == "set") != (tc.classic == 200) || (effective["pull_request"] == true) != tc.wantPR ||
			(effective == nil) != (tc.rules != 200 || tc.data == "[{}]") || len(rec.Responses) != 5 || bytes.Contains(mustJSON(t, summary), []byte("private-org")) {
			t.Fatal(tc, summary)
		}
	}
}

func TestGitHubClassicProtectionAbsence(t *testing.T) {
	const absent = `{"message":"Branch not protected","status":"404"}`
	for _, tc := range []struct {
		code   int
		body   string
		audit  int
		want   string
		issues int
	}{
		{404, absent, 200, "none", 0},
		{404, absent, 403, "none", 1},
		{404, `{"message":"Not Found"}`, 200, "unknown", 1},
		{403, absent, 200, "unknown", 1},
		{404, `{"message":"Branch not protected","status":"403"}`, 200, "unknown", 1},
		{404, `{"message":"Branch not protected","message":"Not Found"}`, 200, "unknown", 1},
		{200, absent, 200, "unknown", 1},
	} {
		g := GitHub{Base: "https://api.github.com", Org: "o", Repos: []string{"o/r"}, HTTP: &http.Client{Transport: trip(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/repos/o/r/branches/main/protection":
				return reply(tc.code, tc.body), nil
			case "/repos/o/r/rules/branches/main":
				return reply(200, `[{"type":"pull_request"}]`), nil
			case "/repos/o/r/actions/secrets":
				return reply(200, `{"secrets":[]}`), nil
			case "/repos/o/r/actions/runs":
				return reply(200, `{"workflow_runs":[]}`), nil
			case "/orgs/o/audit-log":
				return reply(tc.audit, "[]"), nil
			default:
				return reply(200, "[]"), nil
			}
		})}}
		rec, err := g.Collect(nil)
		sum := object(rec.Summary["o/r"])
		if err != nil || sum["protection"] != tc.want || object(sum["effective_rules"])["pull_request"] != true || len(rec.Issues) != tc.issues || len(rec.Responses) != 7 ||
			tc.audit != 200 && !strings.Contains(rec.Issues[0], "organization audit") {
			t.Fatal(tc, err, sum, rec.Issues)
		}
	}
}
