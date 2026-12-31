package computer

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/tools"
)

type fakeLog []entry.Entry

func (f fakeLog) All() []entry.Entry { return f }

func key(c byte) string { return strings.Repeat(string(c), 64) }

// fake is the manager-computer Worker: it checks the token, records what it was sent, and
// chains workspace hashes.
func fake(t *testing.T) (*httptest.Server, *[]map[string]any) {
	var got []map[string]any
	hash := "0"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret" {
			w.WriteHeader(401)
			json.NewEncoder(w).Encode(map[string]any{"error": "unauthorized"})
			return
		}
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		body["_path"] = r.URL.Path
		got = append(got, body)
		switch r.URL.Path {
		case "/run", "/files/write":
			before := hash
			hash = strings.Repeat(string(rune('a'+len(got))), 64)
			json.NewEncoder(w).Encode(map[string]any{"exit_code": 0, "workspace": map[string]any{
				"before": before, "after": hash, "continuity": body["expect"] == nil || body["expect"] == before}})
		case "/files/read":
			json.NewEncoder(w).Encode(map[string]any{"path": body["path"], "text": "hello"})
		default:
			w.WriteHeader(404)
			json.NewEncoder(w).Encode(map[string]any{"error": "not found"})
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &got
}

func newComputer(t *testing.T, srv *httptest.Server, token string) *Computer {
	u, _ := url.Parse(srv.URL)
	return &Computer{Base: u, Token: token, TimeoutS: 300, HTTP: srv.Client()}
}

func TestOffWithoutSettings(t *testing.T) {
	ts, why, err := New(func(string) string { return "" })
	if ts != nil || why == "" || err != nil {
		t.Fatal(ts, why, err)
	}
	_, _, err = New(func(k string) string {
		return map[string]string{"COMPUTER_URL": "http://insecure.example", "COMPUTER_TOKEN": "x"}[k]
	})
	if err == nil {
		t.Fatal("an http URL should be refused")
	}
}

func TestStepsChainWorkspaceHashes(t *testing.T) {
	srv, got := fake(t)
	c := newComputer(t, srv, "secret")
	r1, err := c.Run(tools.Call{Name: "run_command", Args: map[string]any{"command": "echo hi"}, IdempotencyKey: key('1')})
	if err != nil {
		t.Fatal(err)
	}
	after1 := r1.Output.(map[string]any)["workspace"].(map[string]any)["after"]
	if _, err := c.Run(tools.Call{Name: "write_file", Args: map[string]any{"path": "a.txt", "content": "x"}, IdempotencyKey: key('2')}); err != nil {
		t.Fatal(err)
	}
	if (*got)[0]["expect"] != nil {
		t.Fatal("the first step has nothing to expect")
	}
	if (*got)[1]["expect"] != after1 || (*got)[1]["step_key"] != key('2') || (*got)[1]["_path"] != "/files/write" {
		t.Fatalf("second step sent %v", (*got)[1])
	}
	if (*got)[0]["timeout_s"] != 300.0 {
		t.Fatalf("timeout %v", (*got)[0]["timeout_s"])
	}
}

func TestStepNeedsIdempotencyKey(t *testing.T) {
	srv, _ := fake(t)
	c := newComputer(t, srv, "secret")
	if _, err := c.Run(tools.Call{Name: "run_command", Args: map[string]any{"command": "true"}}); err == nil {
		t.Fatal("a step without the intent hash must not run")
	}
}

func TestErrorsCarryTheWorkersMessage(t *testing.T) {
	srv, _ := fake(t)
	c := newComputer(t, srv, "wrong")
	_, err := c.Run(tools.Call{Name: "read_file", Args: map[string]any{"path": "a"}})
	if err == nil || !strings.Contains(err.Error(), "unauthorized") {
		t.Fatal(err)
	}
}

func TestContinuityRecoveredFromLog(t *testing.T) {
	log := fakeLog{
		{"kind": "result", "role": "manager", "outcome": "success", "action": "manager tool: run_command",
			"output": map[string]any{"result": map[string]any{"workspace": map[string]any{"after": key('a')}}}},
		{"kind": "result", "role": "manager", "outcome": "failure", "action": "manager tool: run_command",
			"output": map[string]any{"error": "x"}},
		{"kind": "result", "role": "manager", "outcome": "success", "action": "manager tool: read_file",
			"output": map[string]any{"result": map[string]any{"text": "x"}}},
	}
	srv, got := fake(t)
	c := newComputer(t, srv, "secret")
	c.UseLog(log)
	if _, err := c.Run(tools.Call{Name: "run_command", Args: map[string]any{"command": "true"}, IdempotencyKey: key('3')}); err != nil {
		t.Fatal(err)
	}
	if (*got)[0]["expect"] != key('a') {
		t.Fatalf("expected the hash from the log, sent %v", (*got)[0]["expect"])
	}
}

func TestSpecsPassBuild(t *testing.T) {
	for _, s := range (&Computer{TimeoutS: 300}).Specs() {
		ok := false
		for _, v := range entry.Vocab["operation"] {
			ok = ok || v == s.Operation
		}
		if !ok {
			t.Fatalf("%s: operation %q not in the log's vocabulary", s.Name, s.Operation)
		}
	}
}
