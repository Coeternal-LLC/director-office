package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == "--gateway-child" {
		if RunChild() != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

var (
	fixtureManager  = strings.Repeat("a", 64)
	fixtureSupplier = strings.Repeat("b", 64)
	fixtureID       = strings.Repeat("c", 64)
)

const sample = `{"artwork":"card","publish":false,"shop":"merch","variants":["A","B"]}`

func fixture(t *testing.T, binary, origin string) map[string]string {
	t.Helper()
	dir := t.TempDir()
	raw, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	secret := filepath.Join(dir, "supplier")
	manager := filepath.Join(dir, "manager")
	if err := os.WriteFile(secret, []byte(fixtureSupplier+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manager, []byte(fixtureManager), 0600); err != nil {
		t.Fatal(err)
	}
	return map[string]string{"GATEWAY_CADDY": binary, "GATEWAY_CADDY_SHA256": hex.EncodeToString(sum[:]),
		"GATEWAY_SUPPLIER": origin, "GATEWAY_ACCOUNT": "merch", "GATEWAY_LISTEN": "127.0.0.1:8123",
		"GATEWAY_SECRET_FILE": secret, "GATEWAY_MANAGER_FILE": manager}
}

func TestBeforeStartup(t *testing.T) {
	if cfg, err := Load(func(string) string { return "" }); cfg != nil || err != nil {
		t.Fatal("must be opt-in")
	}
	binary := filepath.Join(t.TempDir(), "dummy")
	if err := os.WriteFile(binary, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	env := fixture(t, binary, "http://127.0.0.1:12345")
	load := func() (*Settings, error) { return Load(func(k string) string { return env[k] }) }
	s, err := load()
	if err != nil {
		t.Fatal(err)
	}
	if s.ManagerToken() != fixtureManager || len(s.Routes()) != 2 {
		t.Fatal("missing credentials or scopes")
	}
	for key, val := range map[string]string{"GATEWAY_CADDY_SHA256": fixtureID, "GATEWAY_CADDY": "", "GATEWAY_MANAGER_FILE": env["GATEWAY_SECRET_FILE"],
		"GATEWAY_LISTEN": "0.0.0.0:9", "GATEWAY_SUPPLIER": "http://127.0.0.1:12345/path", "GATEWAY_ACCOUNT": "wrong account"} {
		old := env[key]
		env[key] = val
		if _, err := load(); err == nil {
			t.Errorf("allowed invalid %s", key)
		}
		env[key] = old
	}
	if err := os.Chmod(env["GATEWAY_MANAGER_FILE"], 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := load(); err == nil {
		t.Fatal("accepted readable manager file")
	}
	if host, err := ManagerHost("0.0.0.0:8181"); err != nil || host != "office-gateway:8181" {
		t.Fatal("container binding")
	}
	if _, err := ManagerHost("127.0.0.2:8181"); err == nil {
		t.Fatal("unapproved address")
	}
}

type core struct {
	dispatch  string
	calls     atomic.Int32
	recovered atomic.Int32
}

func (c *core) Ready(path string) error {
	if !privateSocket(path) {
		return errConfig
	}
	c.dispatch = path
	return nil
}
func (c *core) Request(seq int, token string, body []byte) (int, object, error) {
	c.calls.Add(1)
	if seq != 37 || token != fixtureManager {
		return 403, nil, nil
	}
	if body != nil && string(body) != sample {
		return 502, nil, errors.New("private fixture failure")
	}
	return 200, object{"intent_seq": 42, "result": object{"ok": true}}, nil
}
func (c *core) Outstanding() ([]int, error) { return []int{42}, nil }
func (c *core) Reconcile(seq int) (object, error) {
	c.recovered.Add(1)
	return object{"intent_seq": seq}, nil
}

func TestIntake(t *testing.T) {
	stub := new(core)
	handler := intake{stub, "merch", fixtureSupplier}
	for _, tc := range []struct {
		path, body string
		want       int
	}{
		{"/draft", sample, 200}, {"/draft", sample + " ", 403}, {"/draft", strings.Replace(sample, "false", "true", 1), 403},
		{"/draft", strings.Replace(sample, "merch", "wrong", 1), 403}, {"/draft?x=1", sample, 403}, {"/catalog", sample, 403},
		{"/draft", strings.Repeat("a", 4097), 403}, {"/draft", strings.Replace(sample, "card", "new", 1), 502},
	} {
		r := httptest.NewRequest("POST", tc.path, strings.NewReader(tc.body))
		r.Host = gateHost
		r.Header.Set("Authorization", "Bearer "+fixtureManager)
		r.Header.Set("X-Office-Approval", "37")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != tc.want || strings.Contains(w.Body.String(), "private") {
			t.Fatalf("wrong response %d want %d", w.Code, tc.want)
		}
	}
	if stub.calls.Load() != 2 {
		t.Fatal("bad requests reached core")
	}
}

func binary(t *testing.T) string {
	t.Helper()
	v := os.Getenv("CADDY")
	if v == "" {
		t.Skip("set CADDY to the checked stock 2.11.9 binary")
	}
	return v
}
func stock(t *testing.T, origin string) *Settings {
	t.Helper()
	env := fixture(t, binary(t), origin)
	env["GATEWAY_LISTEN"] = "127.0.0.1:0"
	delete(env, "GATEWAY_MANAGER_FILE")
	s, err := Load(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestStockProxy(t *testing.T) {
	var received atomic.Int32
	supplier := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+fixtureSupplier || len(r.Header.Values("Authorization")) != 1 ||
			r.Header.Get("X-Office-Approval") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("X-Manager") != "" {
			t.Error("credential or header isolation failed")
		}
		w.Header().Set("X-Private", "internal")
		w.Header().Set("Set-Cookie", "private=yes")
		switch r.RequestURI {
		case "/draft":
			b, _ := io.ReadAll(r.Body)
			if r.Header.Get("Idempotency-Key") != fixtureID || string(b) != sample {
				t.Error("operation mismatch")
			}
		case "/receipts/" + fixtureID:
		case "/catalog":
			w.Header().Set("Location", "http://unused.invalid")
			w.WriteHeader(302)
		default:
			t.Error("unknown supplier route")
		}
		_, _ = io.WriteString(w, "{}")
	}))
	defer supplier.Close()
	s := stock(t, supplier.URL)
	stub := new(core)
	g, err := s.Serve(stub)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if !g.Alive() || stub.dispatch != g.Dispatch || stub.recovered.Load() != 0 {
		t.Fatal("startup order")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(g.Dispatch), ".config/caddy/autosave.json")); !os.IsNotExist(err) {
		t.Fatal("Caddy persisted config")
	}
	call := func(dispatch bool, method, path, body string, alter func(*http.Request), expected int) {
		t.Helper()
		host := g.Address
		tr := &http.Transport{DisableKeepAlives: true, DisableCompression: true}
		if dispatch {
			host = dispatchHost
			tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", g.Dispatch)
			}
		}
		client := &http.Client{Timeout: 3 * time.Second, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		req, err := http.NewRequest(method, "http://"+host+path, bytes.NewBufferString(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+fixtureManager)
		req.Header.Set("Cookie", "test=yes")
		req.Header.Set("X-Manager", "private")
		req.Header.Set("X-Office-Approval", "37")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if alter != nil {
			alter(req)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		if res.StatusCode != expected || res.Header.Get("Set-Cookie") != "" || res.Header.Get("Location") != "" || res.Header.Get("X-Private") != "" || bytes.Contains(raw, []byte(fixtureSupplier)) {
			t.Fatalf("%s %s status %d want %d", method, path, res.StatusCode, expected)
		}
	}
	call(false, "GET", "/catalog", "", nil, 200)
	call(false, "POST", "/draft", sample, nil, 200)
	call(false, "POST", "/draft", strings.Repeat("x", 4097), nil, 413)
	call(false, "GET", "/catalog?x=1", "", nil, 403)
	call(false, "GET", "/receipts/"+fixtureID, "", nil, 403)
	call(false, "GET", "/catalog", "", func(r *http.Request) { r.Header.Add("Authorization", "Bearer "+fixtureManager) }, 403)
	call(false, "GET", "/catalog", "", func(r *http.Request) { r.Header.Add("X-Office-Approval", "37") }, 403)
	call(false, "GET", "/catalog", "", func(r *http.Request) { r.Host = dispatchHost }, 403)
	if stub.calls.Load() != 2 || received.Load() != 0 {
		t.Fatal("crossed private boundary")
	}
	call(true, "POST", "/draft", sample, nil, 403)
	call(true, "POST", "/draft", sample, func(r *http.Request) { r.Header.Set("Idempotency-Key", fixtureID) }, 200)
	call(true, "GET", "/receipts/"+fixtureID, "", nil, 200)
	call(true, "GET", "/catalog", "", nil, 502)
	if received.Load() != 3 {
		t.Fatal("retry or unexpected request")
	}
	if _, err := g.Reconcile(42); err != nil || stub.recovered.Load() != 1 {
		t.Fatal("reconciliation")
	}
	if err := g.Close(); err != nil || g.Alive() || privateSocket(g.Dispatch) {
		t.Fatal("listener cleanup")
	}
}

func TestParentExit(t *testing.T) {
	if path := os.Getenv("OC_TEST_CRASH_FILE"); path != "" {
		s := stock(t, "http://127.0.0.1:1")
		g, err := s.Serve(&core{})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(g.Address+"\n"+g.Dispatch), 0600); err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Second)
		g.Close()
		return
	}
	bin := binary(t)
	path := filepath.Join(t.TempDir(), "ready")
	cmd := exec.Command(os.Args[0], "-test.run=^TestParentExit$")
	cmd.Env = []string{"CADDY=" + bin, "OC_TEST_CRASH_FILE=" + path}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	var address, socket string
	for end := time.Now().Add(8 * time.Second); time.Now().Before(end); {
		raw, _ := os.ReadFile(path)
		a, p, ok := strings.Cut(string(raw), "\n")
		if ok && privateSocket(p) {
			address, socket = a, p
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if socket == "" {
		t.Fatal("child was not ready")
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	addr, err := bindAddress(address)
	if err != nil || addr != address {
		t.Fatal("could not recover listener")
	}
	for i := 0; i < 100 && privateSocket(socket); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if privateSocket(socket) {
		t.Fatal("orphaned dispatch")
	}
}

func TestDeadline(t *testing.T) {
	now := time.UnixMilli(1735689600123)
	for _, v := range []object{{"expires_at": "2025-01-01T00:00:00.123Z"}, {"expires_ms": float64(now.UnixMilli())}} {
		if !ActiveAt(v, now.Add(-time.Millisecond)) || ActiveAt(v, now) || ActiveAt(v, now.Add(time.Millisecond)) {
			t.Fatal("expiry boundary")
		}
	}
	for _, v := range []object{{}, {"expires_at": "2026-01-01T00:00:00.123+00:00"}, {"expires_at": "2026-01-01T00:00:00.1234Z"},
		{"expires_at": "2026-01-01T00:00:00.123Z", "expires_ms": nil}, {"expires_at": "2025-02-29T00:00:00.000Z"}, {"expires_ms": 1.9e12 + 0.125}} {
		if ActiveAt(v, now) {
			t.Fatal("accepted ambiguous deadline")
		}
	}
}
