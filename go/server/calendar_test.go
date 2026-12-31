package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/core"
)

// Exercise the actual manager dispatch, private core and signed restart.
// Both model roles and the signing enclave are local test doubles.
func TestManagerCalendarAndSignedReplay(t *testing.T) {
	t.Setenv("COMPLIANCE", "on")
	type obj = map[string]any
	due := time.Now().UTC().AddDate(0, 0, 10).Format(time.DateOnly)
	tool := func(id, name string, arguments obj) obj {
		raw, err := json.Marshal(arguments)
		if err != nil {
			t.Fatal(err)
		}
		return obj{"id": id, "type": "function", "function": obj{"name": name, "arguments": string(raw)}}
	}
	sequence := []any{
		tool("call-0", "add_obligation", obj{"id": "mock-renewal", "entity": "spirit", "title": "Review a sample renewal", "owner": "manager",
			"source": "Synthetic agreement section seven", "proof": "Test vendor receipt", "due": due, "repeat": "monthly"}),
		tool("call-1", "update_obligation", obj{"id": "mock-renewal", "reason": "Allow more review time", "lead_days": 45}),
		tool("call-2", "claim_evidence", obj{"id": "mock-renewal", "due": due, "summary": "A reference for review", "evidence": "record:operator/fixture#1"}),
		tool("retire", "update_obligation", obj{"id": "mock-renewal", "reason": "Do not hide this", "retire": true}),
		tool("legacy", "record_proof", obj{"id": "mock-renewal", "due": due, "summary": "Unsupported closure", "evidence": "record:operator/fixture#1"}),
		tool("call-3", "list_obligations", obj{}),
	}
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Model    string
			Messages []obj
			Tools    []struct{ Function struct{ Name string } }
		}
		if !strings.HasSuffix(r.URL.Path, "/chat/completions") || json.NewDecoder(r.Body).Decode(&body) != nil {
			http.Error(w, "unexpected test request", 400)
			return
		}
		msg := obj{"role": "assistant", "content": "DECISION: authorize"}
		if body.Model == "manager-test" {
			if len(body.Messages) == 2 {
				msg = obj{"role": "assistant", "tool_calls": sequence}
			} else {
				msg["content"] = "Recorded a claim for review."
			}
		} else {
			for _, spec := range body.Tools {
				if spec.Function.Name == "list_obligations" {
					t.Error("manager-only read offered to Director")
				}
			}
		}
		_ = json.NewEncoder(w).Encode(obj{"id": "fixture", "choices": []any{obj{"message": msg}}})
	}))
	defer model.Close()
	socket, _ := fakeDstack(t)
	cfg := testConfig(t, t.TempDir(), socket, model.URL)
	cfg.ManagerAPIKey = "local-fixture"
	cfg.ManagerBaseURL = model.URL
	cfg.ManagerParams = obj{}
	cfg.ManagerBriefPath = filepath.Join(t.TempDir(), "brief")
	cfg.AnchorOff = true
	if err := os.WriteFile(cfg.ManagerBriefPath, []byte("Keep public reminders."), 0600); err != nil {
		t.Fatal(err)
	}
	s, _ := start(t, cfg)
	allowed := obj{"add_obligation": obj{}, "update_obligation": obj{}, "list_obligations": obj{}, "claim_evidence": obj{}}
	_, decision, err := s.office.Decide("local", obj{"question": "Enable fixture reminders?", "context": obj{"proposal": obj{
		"kind": "operating_parameters", "manager": obj{"model": "manager-test"}, "tools": allowed}}})
	if err != nil || decision["outcome"] != "success" {
		t.Fatalf("test delegation failed: %v", err)
	}
	_, report, err := s.office.ManagerTask("local", "Record the test reminder", nil)
	if err != nil || report["outcome"] != "success" {
		t.Fatalf("test manager failed: %v", err)
	}
	check := func(v obj) {
		t.Helper()
		list, ok := v["obligations"].([]any)
		if !ok || len(list) != 1 {
			t.Fatalf("missing obligation in %v", v)
		}
		o := list[0].(obj)
		if o["status"] != "due soon" || o["next_due"] != due || o["lead_days"] != 45.0 || len(o["proofs"].([]any)) != 0 {
			t.Fatalf("wrong occurrence or assigned proof %#v", o)
		}
	}
	success := 0
	denied := map[string]bool{}
	for _, row := range s.office.Store.All() {
		if row["kind"] == "result" && row["outcome"] == "failure" &&
			(row["action"] == "manager tool: update_obligation" || row["action"] == "manager tool: record_proof") {
			denied[row["action"].(string)] = true
			continue
		}
		if row["kind"] != "result" || row["system"] != "compliance calendar" {
			continue
		}
		if row["outcome"] != "success" {
			t.Fatalf("%s: %v", row["action"], row["output"])
		}
		success++
		if row["action"] == "manager tool: list_obligations" {
			result := row["output"].(obj)["result"].(obj)
			check(result)
			latest := result["obligations"].([]any)[0].(obj)["latest_current_claim"].(obj)
			if latest["status"] != "unverified" {
				t.Fatal("claim treated as verified")
			}
		}
	}
	if success != 4 || len(denied) != 2 {
		t.Fatalf("expected four successes, refused retirement and refused legacy proof, got %d and %v", success, denied)
	}
	s.close()
	restarted, _ := start(t, cfg)
	rows := restarted.office.Store.All()
	view, err := core.Calendar(obj{"obligations": []any{}}, time.Now().UTC().Format(time.DateOnly), rows)
	if err != nil {
		t.Fatal(err)
	}
	check(view)
	o := view["obligations"].([]any)[0].(obj)
	if len(o["current_claims"].([]any)) != 1 || len(o["changes"].([]any)) != 1 {
		t.Fatal("lost claim or edit on restart")
	}
	if _, err := restarted.authority.CalendarTool(rows[len(rows)-1]["entry_sha256"].(string)); err == nil {
		t.Fatal("accepted a boot record as an intent")
	}
}

func TestManagerCalendarRequiresSignedOffice(t *testing.T) {
	t.Setenv("COMPLIANCE", "on")
	cfg := testConfig(t, t.TempDir(), filepath.Join(t.TempDir(), "no-signer.sock"), fakeModel(t))
	if s, err := newServer(cfg); err == nil {
		s.close()
		t.Fatal("enabled a signed calendar without a signer")
	}
}
