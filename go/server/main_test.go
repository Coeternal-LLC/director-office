package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/config"
	"github.com/Coeternal-LLC/director-office/go/internal/core"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/mirror"
	"github.com/Coeternal-LLC/director-office/go/internal/tools"
)

// fakeDstack serves the three guest agent v1 calls the office uses on a Unix socket.
func fakeDstack(t *testing.T) (socket string, reportData *[]byte) {
	dir, err := os.MkdirTemp("", "ds") // short path: Unix socket names are limited to ~100 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket = filepath.Join(dir, "dstack.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	var rd []byte
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/GetKey", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Domain, Algorithm string }
		json.NewDecoder(r.Body).Decode(&req)
		if req.Algorithm != "ed25519" && req.Algorithm != "secp256k1" {
			http.Error(w, "bad algorithm", 400)
			return
		}
		k := sha256.Sum256([]byte("app-root/" + req.Algorithm + "/" + req.Domain))
		json.NewEncoder(w).Encode(map[string]any{"key": hex.EncodeToString(k[:]), "public_key": "00", "signature_chain": []string{}})
	})
	mux.HandleFunc("POST /v1/Info", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"app_id": "3e3b98d2063fe0568e0ad99763e49527023dac72",
			"compose_hash": "c0ffee", "instance_id": "1234", "device_id": "abcd", "app_name": "director-office",
			"key_provider_info": `{"name":"kms"}`, "os_image_hash": "beef", "app_compose": "{...}", "vm_config": "{}"})
	})
	mux.HandleFunc("POST /v1/Attest", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ReportData string `json:"report_data"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		rd, _ = hex.DecodeString(req.ReportData)
		json.NewEncoder(w).Encode(map[string]any{"attestation": "a77e57" + req.ReportData})
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return socket, &rd
}

func fakeModel(t *testing.T) string {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/chat/completions") {
			w.Header().Set("x-receipt-id", "rcpt-1")
			w.Write([]byte(`{"id":"chatcmpl-1","choices":[{"message":{"content":"DECISION: retain","reasoning_content":"fine"}}],"usage":{"total_tokens":12}}`))
			return
		}
		w.Write([]byte(`{"receipt_id":"rcpt-1","event_log":[{"type":"upstream.verified","tee":"tdx"}]}`))
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/v1"
}

func testConfig(t *testing.T, data, socket, modelURL string) config.Config {
	charter := filepath.Join(t.TempDir(), "CHARTER.md")
	os.WriteFile(charter, []byte("You are the Director."), 0o644)
	return config.Config{ModelBaseURL: modelURL, ModelName: "qwen/qwen4-35b-a3b", ReasoningEffort: "high",
		MaxTokens: 100, Seed: 42, ModelProvider: map[string]any{"aci_verified": true}, ModelTimeout: time.Minute,
		CharterPath: charter, DataDir: data,
		Callers: map[string][32]byte{"rachel": sha256.Sum256([]byte("secret")), "claude": sha256.Sum256([]byte("other"))}, DstackSocket: socket, ServiceVersion: "test"}
}

func start(t *testing.T, cfg config.Config) (*server, *httptest.Server) {
	s, err := newServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.close)
	h := httptest.NewServer(s.routes())
	t.Cleanup(h.Close)
	return s, h
}

func decide(t *testing.T, base, token, body string) (int, map[string]any) {
	req, _ := http.NewRequest("POST", base+"/decide", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	var out map[string]any
	json.NewDecoder(r.Body).Decode(&out)
	return r.StatusCode, out
}

func getJSON(t *testing.T, url string) (int, map[string]any) {
	r, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	var out map[string]any
	json.NewDecoder(r.Body).Decode(&out)
	return r.StatusCode, out
}

func TestEndToEndInFakeTEE(t *testing.T) {
	socket, reportData := fakeDstack(t)
	data := t.TempDir()
	cfg := testConfig(t, data, socket, fakeModel(t))
	s, srv := start(t, cfg)

	if code, h := getJSON(t, srv.URL+"/health"); code != 200 || h["ok"] != true || h["signed"] != true || h["entries"] != 1.0 {
		t.Fatalf("health %d %v", code, h)
	}
	// The attestation binds the signing keys and the anchor account: report data is sha256 of the
	// canonical {"accounts": [...], "signing_keys": [...]}.
	if s.office.Anchorer == nil {
		t.Fatalf("no anchor account: %s", s.anchorErr)
	}
	att := s.office.Store.All()[0]["evidence"].(map[string]any)
	canon, _ := jcs.Marshal(map[string]any{"accounts": att["accounts"], "signing_keys": att["signing_keys"]})
	want := sha256.Sum256(canon)
	if !bytes.Equal(*reportData, want[:]) || att["quote_report_data"] != hex.EncodeToString(want[:]) {
		t.Fatal("attestation report data does not bind the signing keys and accounts")
	}
	acct := att["accounts"].([]any)[0].(map[string]any)
	if _, id := getJSON(t, srv.URL+"/identity"); id["anchor"].(map[string]any)["address"] != acct["address"] {
		t.Fatalf("identity anchor %v, attested %v", id["anchor"], acct)
	}

	if code, _ := decide(t, srv.URL, "wrong", `{"question":"q"}`); code != 401 {
		t.Fatalf("wrong token got %d", code)
	}
	if code, _ := decide(t, srv.URL, "secret", `{"question":5}`); code != 422 {
		t.Fatalf("bad body got %d", code)
	}
	code, out := decide(t, srv.URL, "secret", `{"question":"Retain the manager?","context":{"quarter":"Q1"}}`)
	if code != 200 || out["outcome"] != "success" || out["receipt_id"] != "rcpt-1" || out["result_seq"] != 2.0 {
		t.Fatalf("decide %d %v", code, out)
	}

	repo := t.TempDir()
	got, err := mirror.Run(srv.URL, repo, true)
	if err != nil || len(got) != 3 {
		t.Fatalf("mirror: %d entries, %v", len(got), err)
	}
	if got, err := mirror.Run(srv.URL, repo, true); err != nil || len(got) != 0 {
		t.Fatalf("second mirror run: %d entries, %v", len(got), err)
	}

	// Restart: same keys, so a boot attestation with a fresh quote; the chain continues.
	srv.Close()
	s.close()
	s2, srv2 := start(t, cfg)
	if s2.office.Store.Len() != 4 || s2.keys[1].PublicKey != s.keys[1].PublicKey {
		t.Fatal("restart should add exactly one boot attestation and keep the SLH-DSA key")
	}
	if boot := s2.office.Store.All()[3]; boot["kind"] != "attestation" || boot["action"] != "boot" {
		t.Fatalf("restart entry %v %v", boot["kind"], boot["action"])
	}
	decide(t, srv2.URL, "secret", `{"question":"again"}`)
	if got, err := mirror.Run(srv2.URL, repo, true); err != nil || len(got) != 3 {
		t.Fatalf("mirror after restart: %d entries, %v", len(got), err)
	}
	log, err := entry.Load(repo)
	if err != nil {
		t.Fatal(err)
	}
	if p := entry.VerifyChain(log, true); len(p) > 0 || len(log) != 6 {
		t.Fatal(len(log), p)
	}
	if _, err := os.Stat(filepath.Join(repo, entry.RepoPath(log[4]))); err != nil {
		t.Fatal(err)
	}

	// A tampered source is refused, and nothing is written.
	srv2.Close()
	s2.close()
	path := filepath.Join(data, "entries.jsonl")
	raw, _ := os.ReadFile(path)
	os.WriteFile(path, bytes.Replace(raw, []byte("DECISION: retain"), []byte("DECISION: replace"), 1), 0o600)
	if bad, err := newServer(cfg); err == nil {
		bad.close()
		t.Fatal("accepted tampered history")
	}
	// Preserve the independent mirror check against a deliberately damaged copy.
	srv3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { data, _ := os.ReadFile(path); w.Write(data) }))
	defer srv3.Close()
	fresh := t.TempDir()
	_, err = mirror.Run(srv3.URL, fresh, true)
	var check *mirror.CheckError
	if !errors.As(err, &check) || !strings.Contains(err.Error(), "seq 2: hash mismatch") {
		t.Fatalf("tampered source not refused: %v", err)
	}
	if entries, _ := os.ReadDir(fresh); len(entries) != 0 {
		t.Fatal("mirror wrote files from a tampered source")
	}
}

func TestRefusesToRunUnsignedInsideTEE(t *testing.T) {
	socket, _ := fakeDstack(t)
	cfg := testConfig(t, t.TempDir(), socket, fakeModel(t))
	// Make key derivation fail: the data dir's keys path is a file, so the SLH-DSA key can't be stored.
	os.WriteFile(filepath.Join(cfg.DataDir, "keys"), []byte("x"), 0o600)
	if s, err := newServer(cfg); err == nil {
		s.close()
		t.Fatal("opened unsigned writer in a TEE")
	}
	if info, err := os.Stat(filepath.Join(cfg.DataDir, "entries.jsonl")); err == nil && info.Size() != 0 {
		t.Fatal("wrote without signing keys")
	}
}

func TestOutsideTEEUnsigned(t *testing.T) {
	cfg := testConfig(t, t.TempDir(), filepath.Join(t.TempDir(), "none.sock"), fakeModel(t))
	_, srv := start(t, cfg)
	if code, _ := decide(t, srv.URL, "secret", `{"question":"q"}`); code != 200 {
		t.Fatal(code)
	}
	if _, err := mirror.Run(srv.URL, t.TempDir(), true); err == nil {
		t.Fatal("unsigned log mirrored with signatures required")
	}
	// attestation (no keys, not in a TEE), intent, result
	if got, err := mirror.Run(srv.URL, t.TempDir(), false); err != nil || len(got) != 3 {
		t.Fatalf("%d %v", len(got), err)
	}
}

func TestNamedCallersRecordedInIntent(t *testing.T) {
	cfg := testConfig(t, t.TempDir(), filepath.Join(t.TempDir(), "none.sock"), fakeModel(t))
	s, srv := start(t, cfg)
	for _, tc := range []struct{ token, caller string }{{"secret", "rachel"}, {"other", "claude"}} {
		code, out := decide(t, srv.URL, tc.token, `{"question":"q"}`)
		if code != 200 {
			t.Fatalf("%s: %d", tc.caller, code)
		}
		seq, _ := entry.Int(out["intent_seq"])
		intent := s.office.Store.All()[seq]
		if got := intent["input"].(map[string]any)["caller"]; got != tc.caller {
			t.Fatalf("intent caller %v, want %s", got, tc.caller)
		}
		// The model never sees who called.
		result := s.office.Store.All()[seq+1]
		body, _ := json.Marshal(result["model_call"].(map[string]any)["request_body"])
		if strings.Contains(string(body), tc.caller) {
			t.Fatalf("caller name %q leaked into the model request", tc.caller)
		}
	}
	for _, name := range []string{"review_of", "github_grant", "github_grant_revoke"} {
		code, _ := decide(t, srv.URL, "secret", `{"question":"q","context":{"`+name+`":{}}}`)
		if code != 422 {
			t.Fatalf("reserved procedure %s: %d", name, code)
		}
	}
	for _, bad := range []string{"", "secretx", "Bearer"} {
		if code, _ := decide(t, srv.URL, bad, `{"question":"q"}`); code != 401 {
			t.Fatalf("token %q got %d", bad, code)
		}
	}
	if _, id := getJSON(t, srv.URL+"/identity"); fmt.Sprint(id["callers"]) != "[claude rachel]" {
		t.Fatalf("identity callers %v", id["callers"])
	}
}

func TestNoCallersMeansNoDecisions(t *testing.T) {
	cfg := testConfig(t, t.TempDir(), filepath.Join(t.TempDir(), "none.sock"), fakeModel(t))
	cfg.Callers = nil
	_, srv := start(t, cfg)
	if code, _ := decide(t, srv.URL, "secret", `{"question":"q"}`); code != 503 {
		t.Fatalf("got %d, want 503", code)
	}
}

func TestManagerSetUpFromToolsets(t *testing.T) {
	cfg := testConfig(t, t.TempDir(), filepath.Join(t.TempDir(), "none.sock"), fakeModel(t))
	s, _ := start(t, cfg)
	envOf := func(m map[string]string) tools.Env { return func(k string) string { return m[k] } }

	s.office.Manager, s.managerErr = nil, ""
	s.setUpManager(cfg, envOf(map[string]string{"LIMITS": "on"}))
	if s.office.Manager != nil || !strings.Contains(s.managerErr, "MANAGER_API_KEY") {
		t.Fatalf("no manager key: %v %q", s.office.Manager, s.managerErr)
	}
	cfg.ManagerAPIKey = "m"
	s.office.Manager, s.managerErr = nil, ""
	s.setUpManager(cfg, envOf(nil))
	if s.office.Manager != nil || !strings.Contains(s.managerErr, "no toolset") || s.toolsetsOff["limits"] == "" {
		t.Fatalf("no toolsets: %q %v", s.managerErr, s.toolsetsOff)
	}
	s.office.Manager, s.managerErr = nil, ""
	s.setUpManager(cfg, envOf(map[string]string{"LIMITS": "on"}))
	if s.office.Manager == nil || s.managerErr != "" {
		t.Fatalf("limits on: %q", s.managerErr)
	}
	info := s.managerInfo().(map[string]any)
	if info["enabled"] != true || len(info["toolsets"].([]any)) != 1 {
		t.Fatalf("identity %v", info)
	}
}

func TestToolsetKeys(t *testing.T) {
	cfg := testConfig(t, t.TempDir(), filepath.Join(t.TempDir(), "none.sock"), fakeModel(t))
	cfg.ManagerAPIKey = "m"
	s, _ := start(t, cfg)
	env := func(k string) string { return map[string]string{"KEYTEST": "on"}[k] }

	// No TEE here: a toolset that needs its own key is off, and says why.
	s.office.Manager, s.managerErr, s.tsKeys, s.tsAccounts = nil, "", nil, nil
	s.setUpManager(cfg, env)
	if !strings.Contains(s.toolsetsOff["keytest"], "TEE") || s.office.Manager != nil {
		t.Fatalf("%v %q", s.toolsetsOff, s.managerErr)
	}
	// With a key function, it is on and its account is listed for the attestation.
	s.office.Manager, s.managerErr = nil, ""
	s.tsKeys = func(domain, alg string) ([]byte, error) { return bytes.Repeat([]byte{7}, 32), nil }
	s.setUpManager(cfg, env)
	if s.office.Manager == nil || len(s.tsAccounts) != 1 {
		t.Fatalf("%q %v", s.managerErr, s.tsAccounts)
	}
}

func TestServeDesign(t *testing.T) {
	cfg := testConfig(t, t.TempDir(), filepath.Join(t.TempDir(), "none.sock"), fakeModel(t))
	_, srv := start(t, cfg)
	resp, err := http.Get(srv.URL + "/designs/test-print.png")
	if err != nil || resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "image/png" || len(resp.Header.Get("ETag")) != 66 {
		t.Fatal(resp, err)
	}
	for _, p := range []string{"/designs/test-print", "/designs/..%2Fmain.go.png", "/designs/nope.png"} {
		if r, _ := http.Get(srv.URL + p); r.StatusCode != 404 {
			t.Fatalf("%s: %d", p, r.StatusCode)
		}
	}
}

// keyTest is a test toolset that holds a key of its own, like a wallet.
type keyTest struct{ addr string }

func init() {
	tools.Register("keytest", func(env tools.Env) (tools.Toolset, string, error) {
		if env("KEYTEST") != "on" {
			return nil, "KEYTEST is not on", nil
		}
		return &keyTest{}, "", nil
	})
}

func (k *keyTest) Name() string   { return "keytest" }
func (k *keyTest) System() string { return "test" }
func (k *keyTest) Host() string   { return "" }
func (k *keyTest) Notes() string  { return "" }
func (k *keyTest) Specs() []tools.Spec {
	return []tools.Spec{{Name: "keytest_read", Operation: "read"}}
}
func (k *keyTest) Run(tools.Call) (tools.Result, error) {
	return tools.Result{Output: k.addr}, nil
}
func (k *keyTest) UseKeys(f tools.KeyFunc) error {
	if f == nil {
		return fmt.Errorf("needs a key from the TEE")
	}
	b, err := f("keytest", "secp256k1")
	if err != nil {
		return err
	}
	k.addr = fmt.Sprintf("%x", b[:4])
	return nil
}
func (k *keyTest) Accounts() []map[string]any {
	return []map[string]any{{"address": k.addr, "purpose": "test", "key_domain": "keytest"}}
}

func TestChatPrivacy(t *testing.T) {
	t.Setenv("PUBLIC_CHAT", "on")
	s, h := start(t, testConfig(t, t.TempDir(), filepath.Join(t.TempDir(), "none.sock"), fakeModel(t)))
	post := func(body string, status int) {
		t.Helper()
		r, err := http.Post(h.URL+"/chat", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		var out map[string]any
		if err := json.NewDecoder(r.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		if r.StatusCode != status || strings.Contains(fmt.Sprint(out), "synthetic") {
			t.Fatalf("status %d body %v", r.StatusCode, out)
		}
		if status == 200 && out["outcome"] != "success" {
			t.Fatal(out)
		}
	}
	before := s.office.Store.Len()
	post(`{"question":"synthetic@example.invalid"}`, 422)
	post(`{"question":"hi","earlier":[{"answer":"synthetic@example.invalid"}]}`, 422)
	if s.office.Store.Len() != before {
		t.Fatal("blocked input was logged")
	}
	post(`{"question":"hello"}`, 200)
	s.startupErr = "synthetic internal error"
	post(`{"question":"hello"}`, 503)
}

func TestAuthorityUnavailableIsNotAnEmptyJournal(t *testing.T) {
	s, srv := start(t, testConfig(t, t.TempDir(), "", fakeModel(t)))
	assertUnavailable := func() {
		t.Helper()
		for _, path := range []string{"/health", "/entries", "/entries/latest"} {
			if status, body := getJSON(t, srv.URL+path); status != 503 || body["entries"] != nil || body["ok"] != false {
				t.Fatalf("%s appeared usable: %d %v", path, status, body)
			}
		}
	}
	if err := os.Rename(filepath.Join(s.cfg.DataDir, "entries.jsonl"), filepath.Join(s.cfg.DataDir, "displaced")); err != nil {
		t.Fatal(err)
	}
	assertUnavailable()
	s.close()
	assertUnavailable()
}

func TestCannotReopenSignedLogWithoutSigner(t *testing.T) {
	socket, _ := fakeDstack(t)
	cfg := testConfig(t, t.TempDir(), socket, fakeModel(t))
	s, h := start(t, cfg)
	h.Close()
	s.close()
	cfg.DstackSocket = filepath.Join(cfg.DataDir, "missing.sock")
	if unsigned, err := newServer(cfg); err == nil {
		unsigned.close()
		t.Fatal("signed journal reopened unsigned")
	}
}

func TestReadOnlyScheduleVerifiesSignedPrefix(t *testing.T) {
	socket, _ := fakeDstack(t)
	s, _ := start(t, testConfig(t, t.TempDir(), socket, fakeModel(t)))
	seed := map[string]any{"obligations": []any{map[string]any{
		"id": "example", "entity": "spirit", "title": "Review sample", "owner": "manager", "due": "2027-01-01", "source": "Fixture schedule", "proof": "Test receipt",
	}}}
	rows, err := s.office.Store.CheckedAll()
	if err != nil {
		t.Fatal(err)
	}
	head := rows[0]["entry_sha256"]
	view, err := core.Calendar(seed, "2027-01-01", rows)
	if err != nil || view["log_head"] != head {
		t.Fatalf("signed inspection: %v %v", view, err)
	}
	rows[0]["action"] = "substituted"
	if _, err = core.Calendar(seed, "2027-01-01", rows); err == nil {
		t.Fatal("modified history accepted")
	}
	if s.office.Store.Len() != 1 || s.office.Store.Last()["entry_sha256"] != head {
		t.Fatal("read-only inspection changed the Office")
	}
}

func TestDrainActiveCallback(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	draining := make(chan struct{})
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stop()
		select {
		case <-draining:
			if r.Context().Err() != nil {
				t.Error("callback canceled early")
			}
			w.WriteHeader(204)
		case <-time.After(3 * time.Second):
			t.Error("intake still open")
		}
	})}
	server.RegisterOnShutdown(func() { close(draining) })
	done := make(chan error, 1)
	go func() { done <- serve(ctx, server, listener) }()
	resp, err := http.Get("http://" + listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if err := <-done; err != nil || resp.StatusCode != 204 || waitFor(ctx, time.Second) {
		t.Fatal(err, resp.StatusCode)
	}
}
