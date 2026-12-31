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
	hash := key('a')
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
			json.NewEncoder(w).Encode(map[string]any{"step_key": body["step_key"], "command_uid": 1000, "interrupted": false, "exit_code": 0, "workspace": map[string]any{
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

func TestRejectRootWrongIntentAndDiscontinuousReports(t *testing.T) {
	for _, mutate := range []func(map[string]any){
		func(r map[string]any) { r["command_uid"] = 0 },
		func(r map[string]any) { r["step_key"] = key('3') },
		func(r map[string]any) { r["interrupted"] = true },
		func(r map[string]any) { r["workspace"].(map[string]any)["before"] = key('d') },
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			data := map[string]any{"step_key": key('1'), "command_uid": 1000, "interrupted": false, "workspace": map[string]any{"before": key('a'), "after": key('b'), "continuity": true}}
			mutate(data)
			json.NewEncoder(w).Encode(data)
		}))
		c := newComputer(t, srv, "secret")
		c.expect = key('a')
		if _, err := c.step("/run", key('1'), map[string]any{}); err == nil || c.expect != key('a') {
			t.Fatal("accepted bad report")
		}
		srv.Close()
	}
}

func TestNoRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/run" {
			t.Error("redirect followed")
			return
		}
		http.Redirect(w, r, "/other", 307)
	}))
	defer srv.Close()
	if _, err := newComputer(t, srv, "secret").step("/run", key('1'), map[string]any{}); err == nil {
		t.Fatal("redirect accepted")
	}
}

func TestReadOnlyLostStepRecovery(t *testing.T) {
	var commands, lookups int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body entry.Entry
		if r.Header.Get("Authorization") != "Bearer synthetic" || json.NewDecoder(r.Body).Decode(&body) != nil {
			t.Error("unauthorized")
			return
		}
		switch r.URL.Path {
		case "/run":
			commands++
			if commands == 1 {
				w.WriteHeader(502)
				return
			} // step finished, reply lost
			if body["expect"] != key('b') || body["step_key"] != key('3') {
				t.Error("stale workspace or repeated command")
			}
			json.NewEncoder(w).Encode(entry.Entry{"step_key": key('3'), "command_uid": 1000, "interrupted": false, "workspace": entry.Entry{"before": key('b'), "after": key('c'), "continuity": true}})
		case "/result":
			lookups++
			if len(body) != 1 || body["step_key"] != key('1') {
				t.Error("unexpected recovery request")
			}
			json.NewEncoder(w).Encode(entry.Entry{"step_key": key('1'), "command_uid": 1000, "interrupted": false, "workspace": entry.Entry{"before": key('a'), "after": key('b'), "continuity": true}})
		default:
			t.Error("unexpected route")
		}
	}))
	defer srv.Close()
	fresh := func() *Computer { return newComputer(t, srv, "synthetic") }
	c := fresh()
	run := func(c *Computer, k byte) error {
		_, err := c.Run(tools.Call{Name: "run_command", IdempotencyKey: key(k), Args: entry.Entry{"command": "true"}})
		return err
	}
	if run(c, '1') == nil {
		t.Fatal("lost reply was accepted")
	}
	proposal := entry.Entry{"kind": "operating_parameters", "tools": entry.Entry{"reconcile_workspace": entry.Entry{}}}
	rows := fakeLog{
		{"kind": "intent", "role": "director", "operation": "decide", "input": entry.Entry{"request": entry.Entry{"context": entry.Entry{"proposal": proposal}}}},
		{"kind": "result", "role": "director", "operation": "decide", "outcome": "success", "output": entry.Entry{"content": "DECISION: authorize"}, "refers_to": entry.Entry{"seq": 0.0}},
		{"kind": "result", "role": "manager", "action": actionPrefix + "write_file", "outcome": "success", "output": entry.Entry{"result": entry.Entry{"workspace": entry.Entry{"after": key('a')}}}},
		{"kind": "intent", "role": "manager", "outcome": "pending", "action": actionPrefix + "run_command", "entry_sha256": key('1'), "system": c.System(), "via": c.Host()},
		{"kind": "result", "role": "manager", "action": actionPrefix + "run_command", "outcome": "unknown", "refers_to": entry.Entry{"seq": 3.0}},
		{"kind": "intent", "role": "manager", "operation": "update", "outcome": "pending", "action": actionPrefix + "reconcile_workspace", "system": c.System(), "via": c.Host(), "entry_sha256": key('2'), "input": entry.Entry{"parameters_seq": 1.0, "arguments_text": `{"intent_seq":3}`}},
	}
	c = fresh()
	call := tools.Call{Name: "reconcile_workspace", IdempotencyKey: key('2'), Args: entry.Entry{"intent_seq": 3.0}}
	c.UseLog(rows)
	for _, x := range []struct {
		index int
		key   string
		bad   any
	}{{3, "via", "other"}, {4, "outcome", "success"}, {5, "entry_sha256", key('e')}, {1, "outcome", "failure"}} {
		old := rows[x.index][x.key]
		rows[x.index][x.key] = x.bad
		if _, err := c.Run(call); err == nil {
			t.Fatal("unrelated or stale result retrieved")
		}
		rows[x.index][x.key] = old
	}
	out, err := c.Run(call)
	if err != nil || object(out.Output)["recovered_intent_seq"] != 3 {
		t.Fatal(err)
	}
	rows = append(rows, entry.Entry{"kind": "result", "role": "manager", "action": actionPrefix + "reconcile_workspace", "outcome": "success", "refers_to": entry.Entry{"seq": 5.0}, "output": entry.Entry{"result": out.Output}})
	c = fresh()
	c.UseLog(rows)
	if _, err = c.Run(call); err == nil {
		t.Fatal("replayed recovery")
	}
	if err = run(c, '3'); err != nil || commands != 2 || lookups != 1 {
		t.Fatal(commands, lookups, err)
	}
}
