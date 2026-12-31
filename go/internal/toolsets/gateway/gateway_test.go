package gateway

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/tools"
)

type forbiddenReader struct{}

func (forbiddenReader) All() []entry.Entry { panic("Director tried to re-enter the writer") }

type unavailableReader struct{ forbiddenReader }

func (unavailableReader) CheckedAll() ([]entry.Entry, error) {
	return nil, errors.New("private backend error")
}

func TestRegistrationAndDirectorRefusal(t *testing.T) {
	env := map[string]string{}
	get := func(key string) string { return env[key] }
	sets, off, err := tools.Build(get)
	if err != nil || len(sets) != 0 || off["gateway"] == "" {
		t.Fatal("gateway should be off")
	}
	// No process is launched in this factory-only test.
	dir := t.TempDir()
	for key, contents := range map[string]string{"GATEWAY_CADDY": "test", "GATEWAY_MANAGER_FILE": strings.Repeat("d", 64), "GATEWAY_SECRET_FILE": strings.Repeat("e", 64)} {
		path := filepath.Join(dir, key)
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		env[key] = path
	}
	hash := sha256.Sum256([]byte("test"))
	env["GATEWAY_CADDY_SHA256"] = hex.EncodeToString(hash[:])
	env["GATEWAY_SUPPLIER"] = "http://127.0.0.1:8124"
	env["GATEWAY_LISTEN"] = "127.0.0.1:8123"
	env["GATEWAY_ACCOUNT"] = "merch"
	sets, _, err = tools.Build(get)
	if err != nil || len(sets) != 1 || sets[0].Name() != "gateway" {
		t.Fatal("registration failed")
	}
	set := sets[0]
	set.(tools.UsesLog).UseLog(forbiddenReader{})
	if _, err := set.Run(tools.Call{Name: catalog}); err == nil || errors.Is(err, ErrUnknown) {
		t.Fatal("invalid Director outcome")
	}
	set.(tools.UsesLog).UseLog(unavailableReader{})
	if _, err := set.Run(tools.Call{Name: draft, IdempotencyKey: "nonempty"}); err == nil || errors.Is(err, ErrUnknown) || strings.Contains(err.Error(), "private") {
		t.Fatal("failed preflight disclosed state")
	}
	for _, endpoint := range []string{"127.0.0.1:0", "192.0.2.1:8000", "0.0.0.0:8080", "malformed"} {
		if _, err := New(endpoint, strings.Repeat("a", 64)); err == nil {
			t.Fatal("accepted unbound endpoint")
		}
	}
}

func TestNoRedirectNoRetryUnknownAfterSend(t *testing.T) {
	var count atomic.Int32
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch count.Add(1) {
		case 1:
			w.Header().Set("Location", "/other")
			w.WriteHeader(302)
		case 2:
			http.Error(w, "private", 502)
		case 3:
			_, _ = w.Write([]byte(`{"result":{},"result":{}}`))
		case 4:
			_, _ = w.Write([]byte(`{"result":{}}`))
		default:
			http.Error(w, "private", 403)
		}
	}))
	defer fake.Close()
	ts, err := New(fake.Listener.Addr().String(), strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	m := ts.(*manager)
	m.UseLog(unavailableReader{})
	checked := checkedCall{manager: m, authorization: 3}
	for i := int32(1); i <= 5; i++ {
		_, err := checked.submit()
		if err == nil || errors.Is(err, ErrUnknown) != (i != 5) || strings.Contains(err.Error(), "private") || count.Load() != i {
			t.Fatalf("wrong status or retry at step %d", i)
		}
	}
}
