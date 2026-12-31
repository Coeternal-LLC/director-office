package collect

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPhala(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "phak" {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/cvms/app_abc":
			json.NewEncoder(w).Encode(map[string]any{"status": "running", "compose_hash": "0xc0"})
		case "/cvms/app_abc/operations":
			json.NewEncoder(w).Encode(map[string]any{"items": []any{
				map[string]any{"operation_type": "compose_update", "status": "completed", "started_at": "2026-12-05T20:00:00Z",
					"triggered_by_username": "rachel", "correlation_id": "c2"},
				map[string]any{"operation_type": "power_on", "status": "completed", "started_at": "2026-12-05T19:00:00Z", "correlation_id": "c1"}},
				"next_cursor": nil})
		}
	}))
	defer srv.Close()
	p := &Phala{Base: srv.URL, Key: "phak", CVMs: []string{"app_abc"}, HTTP: srv.Client()}
	rec, err := p.Collect(map[string]any{"app_abc": "2026-12-01T00:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	s := rec.Summary["app_abc"].(map[string]any)
	ops := s["operations"].([]any)
	if s["status"] != "running" || len(ops) != 2 || ops[0].(map[string]any)["correlation_id"] != "c1" {
		t.Fatalf("%v", s)
	}
	if b, _ := json.Marshal(rec.Summary); strings.Contains(string(b), "rachel") {
		t.Fatal("who triggered an operation stays in the private file")
	}
	if rec.Cursor.(map[string]any)["app_abc"] != "2026-12-05T20:00:00Z" {
		t.Fatal(rec.Cursor)
	}
}

func TestGitHub(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/repos/o/r/keys":
			w.Write([]byte(`[{"id":1,"title":"mirror","read_only":false,"key":"ssh-ed25519 AAAA","created_at":"2026-12-02T00:00:00Z"}]`))
		case r.URL.Path == "/repos/o/r/branches/main/protection":
			w.WriteHeader(404)
		case r.URL.Path == "/repos/o/r/actions/secrets":
			w.Write([]byte(`{"secrets":[{"name":"CLAUDE_TRIGGER_TOKEN","updated_at":"2026-12-04T00:00:00Z"}]}`))
		case r.URL.Path == "/repos/o/r/actions/runs":
			w.Write([]byte(`{"workflow_runs":[{"id":7,"name":"mirror","status":"completed","conclusion":"success","created_at":"2026-12-05T10:00:00Z"},
				{"id":8,"name":"mirror","status":"in_progress","created_at":"2026-12-05T10:10:00Z"},
				{"id":9,"name":"mirror","status":"completed","created_at":"2026-12-05T10:20:00Z"}]}`))
		case r.URL.Path == "/repos/o/r/actions/runs/7/logs":
			w.Write([]byte("PK fake zip"))
		case r.URL.Path == "/orgs/o/audit-log":
			w.WriteHeader(404)
		default:
			w.WriteHeader(500)
		}
	}))
	defer srv.Close()
	g := &GitHub{Base: srv.URL, Token: "ghp", Org: "o", Repos: []string{"o/r"}, HTTP: srv.Client()}
	rec, err := g.Collect(nil)
	if err != nil {
		t.Fatal(err)
	}
	s := rec.Summary["o/r"].(map[string]any)
	runs := s["runs"].([]any)
	if s["protection"] != "unknown" || len(runs) != 1 || rec.Cursor.(map[string]any)["o/r"] != "2026-12-05T10:00:00Z" {
		t.Fatalf("an unfinished run must hold the cursor back: %v %v", s, rec.Cursor)
	}
	if b, _ := json.Marshal(rec.Summary); strings.Contains(string(b), "AAAA") {
		t.Fatal("the summary keeps key titles, not key material")
	}
	if rec.Summary["org_audit_log"] != "HTTP 404" {
		t.Fatal(rec.Summary["org_audit_log"])
	}
}

func TestCloudflare(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"result": []any{
			map[string]any{"action": map[string]any{"time": "t1", "type": "view"}, "resource": map[string]any{"product": "workers"},
				"actor": map[string]any{"type": "user", "email": "someone@example.com"}},
			map[string]any{"action": map[string]any{"time": "t2", "type": "update", "result": "success"},
				"resource": map[string]any{"product": "workers", "type": "scripts", "id": "coeternal-cron"},
				"actor":    map[string]any{"type": "user", "email": "someone@example.com"}}},
			"result_info": map[string]any{}})
	}))
	defer srv.Close()
	cf := &Cloudflare{Base: srv.URL, Token: "cft", Account: "acc", HTTP: srv.Client()}
	rec, err := cf.Collect(nil)
	if err != nil {
		t.Fatal(err)
	}
	ch := rec.Summary["changes"].([]any)
	if len(ch) != 1 || ch[0].(map[string]any)["resource_id"] != "coeternal-cron" {
		t.Fatal(rec.Summary)
	}
	if b, _ := json.Marshal(rec.Summary); strings.Contains(string(b), "example.com") {
		t.Fatal("actor emails stay in the private file")
	}
}
