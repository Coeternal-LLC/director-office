package collect

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIncreasePagesAndResumes(t *testing.T) {
	events := []map[string]any{
		{"id": "event_1", "created_at": "2026-12-05T10:00:00Z", "category": "account.created"},
		{"id": "event_2", "created_at": "2026-12-05T11:00:00Z", "category": "transaction.created"},
		{"id": "event_3", "created_at": "2026-12-05T12:00:00Z", "category": "transaction.created"},
	}
	txs := []map[string]any{
		{"id": "transaction_1", "created_at": "2026-12-05T11:00:00Z", "amount": 5000.0, "description": "Ada Lovelace",
			"source": map[string]any{"category": "inbound_ach_transfer"}},
		{"id": "transaction_2", "created_at": "2026-12-05T12:00:00Z", "amount": -1500.0,
			"source": map[string]any{"category": "account_transfer_intention"}},
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sk-test" {
			w.WriteHeader(401)
			return
		}
		after := r.URL.Query().Get("created_at.after")
		var src []map[string]any
		switch r.URL.Path {
		case "/events":
			src = events
		case "/transactions":
			src = txs
		}
		var out []map[string]any
		for _, e := range src {
			if e["created_at"].(string) > after {
				out = append(out, e)
			}
		}
		// two per page
		var next any
		if r.URL.Query().Get("cursor") == "" && len(out) > 2 {
			out, next = out[:2], "page2"
		} else if r.URL.Query().Get("cursor") == "page2" {
			out = out[2:]
		}
		json.NewEncoder(w).Encode(map[string]any{"data": out, "next_cursor": next})
	}))
	defer srv.Close()
	inc := &Increase{Base: srv.URL, Key: "sk-test", HTTP: srv.Client()}
	rec, err := inc.Collect(map[string]any{"events_after": "2026-12-01T00:00:00Z", "transactions_after": "2026-12-01T00:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	ev := rec.Summary["events"].(map[string]any)
	tx := rec.Summary["transactions"].(map[string]any)
	if ev["count"] != 3.0 || tx["count"] != 2.0 || tx["total_in_cents"] != 5000.0 || tx["total_out_cents"] != 1500.0 {
		t.Fatalf("summary %v %v", ev, tx)
	}
	b, _ := json.Marshal(rec.Summary)
	if strings.Contains(string(b), "Lovelace") {
		t.Fatal("the public summary names a person")
	}
	f := rec.Responses[0].Evidence
	if f["endpoint"] != srv.URL+"/events" || f["tls"] == nil || len(f["tls"].(map[string]any)["chain"].([]any)) == 0 {
		t.Fatalf("fetch evidence %v", f)
	}
	if strings.Contains(string(mustJSON(t, f)), "sk-test") {
		t.Fatal("the key reached the evidence")
	}
	if cur := rec.Cursor.(map[string]any); cur["events_after"] != "2026-12-05T12:00:00Z" {
		t.Fatalf("cursor %v", cur)
	}
	again, err := inc.Collect(rec.Cursor)
	if err != nil || again.Summary["events"].(map[string]any)["count"] != 0.0 {
		t.Fatalf("resume should find nothing new: %v %v", again.Summary, err)
	}
}

func TestOpenRouterGenerations(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/key":
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"usage": 0.25, "limit": 10.0, "limit_remaining": 9.75}})
		case r.URL.Path == "/generation" && r.URL.Query().Get("id") == "gen-1":
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"id": "gen-1", "total_cost": 0.2,
				"provider_name": "Phala", "model": "google/gemini-4-carbon"}})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	calls := []string{"gen-1", "gen-2"}
	or := &OpenRouter{Base: srv.URL, Key: "sk-or", HTTP: srv.Client(),
		Calls: func(from int) ([]string, int) {
			if from > 0 {
				return nil, 9
			}
			return calls, 9
		}}
	rec, err := or.Collect(nil)
	if err != nil {
		t.Fatal(err)
	}
	g := rec.Summary["generations"].(map[string]any)
	if g["count"] != 1.0 || g["total_cost"] != 0.2 || g["providers"].(map[string]any)["Phala"] != 1.0 {
		t.Fatalf("generations %v", g)
	}
	cur := rec.Cursor.(map[string]any)
	if cur["through_seq"] != 9.0 || len(cur["pending"].([]any)) != 1 {
		t.Fatalf("gen-2 should stay pending: %v", cur)
	}
	if rec.Summary["key"].(map[string]any)["usage"] != 0.25 {
		t.Fatal(rec.Summary["key"])
	}
}

func mustJSON(t *testing.T, v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
