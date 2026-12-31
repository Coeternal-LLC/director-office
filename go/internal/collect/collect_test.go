package collect

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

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
