package office

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/Coeternal-LLC/director-office/go/internal/collect"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	priv "github.com/Coeternal-LLC/director-office/go/internal/private"
)

type stubSource struct {
	calls   int
	cursors []any
	fail    bool
}

func (s *stubSource) Name() string   { return "stub" }
func (s *stubSource) System() string { return "Stub bank" }
func (s *stubSource) Host() string   { return "bank.test" }
func (s *stubSource) Gaps() []string { return []string{"dashboard actions"} }
func (s *stubSource) Collect(cursor any) (*collect.Record, error) {
	s.calls++
	s.cursors = append(s.cursors, cursor)
	body := []byte(`{"data":[{"id":"t1","description":"paid by Ada Lovelace"}]}`)
	sum := sha256.Sum256(body)
	r := &collect.Response{Body: body, Evidence: map[string]any{"endpoint": "https://bank.test/transactions",
		"http_status": 200.0, "response_sha256": hex.EncodeToString(sum[:])}}
	rec := &collect.Record{Responses: []*collect.Response{r}, Summary: map[string]any{"count": 1.0},
		Cursor: map[string]any{"after": "t" + string(rune('0'+s.calls))}}
	if s.fail {
		return rec, errors.New("HTTP 500")
	}
	return rec, nil
}

func TestCollectRecordsEvidenceAndPrivateBodies(t *testing.T) {
	o, _ := newOffice(t, signer(t))
	reader, _ := age.GenerateHybridIdentity()
	o.Private = &PrivateFiles{Dir: t.TempDir(), Recipients: []age.Recipient{reader.Recipient()}}
	src := &stubSource{}
	e, err := o.Collect(src)
	if err != nil || e["kind"] != "attestation" || e["action"] != CollectPrefix+"stub" || e["outcome"] != "success" {
		t.Fatalf("%v %v", e, err)
	}
	all := o.Store.All()
	logged, _ := jsonString(all)
	if strings.Contains(logged, "Lovelace") {
		t.Fatal("a vendor response body reached the public entry")
	}
	ct, err := os.ReadFile(o.Private.Path(0))
	if err != nil {
		t.Fatal(err)
	}
	pf, err := priv.Open(ct, reader)
	if err != nil {
		t.Fatal(err)
	}
	if p := priv.Check(pf, all[0]); len(p) > 0 {
		t.Fatal(p)
	}
	if b, _ := jsonString(pf); !strings.Contains(b, "Lovelace") {
		t.Fatal("the body should be kept in the private file")
	}
	// resumes from the recorded cursor; a failure keeps the old cursor
	src.fail = true
	f, _ := o.Collect(src)
	if f["outcome"] != "failure" || src.cursors[1].(map[string]any)["after"] != "t1" {
		t.Fatalf("second run: %v from %v", f["outcome"], src.cursors[1])
	}
	src.fail = false
	o.Collect(src)
	if src.cursors[2].(map[string]any)["after"] != "t1" {
		t.Fatalf("after a failure, resume from the last good cursor: %v", src.cursors[2])
	}
	if p := entry.VerifyChain(o.Store.All(), false); len(p) > 0 {
		t.Fatal(p)
	}
	files, _ := filepath.Glob(filepath.Join(o.Private.Dir, "*.age"))
	if len(files) != 3 {
		t.Fatalf("each run keeps its bodies: %d files", len(files))
	}
}

func TestOpenRouterCalls(t *testing.T) {
	o, _ := newOffice(t, signer(t))
	if _, err := o.appendEntry(map[string]any{"kind": "intent", "operation": "run", "action": "x", "role": "manager", "outcome": "pending",
		"system": "m", "model_call": map[string]any{"base_url": "https://openrouter.ai/api/v1",
			"response_id": "gen-1"}}); err != nil {
		t.Fatal(err)
	}
	o.appendEntry(map[string]any{"kind": "intent", "operation": "run", "action": "y", "role": "director", "outcome": "pending",
		"system": "m", "model_call": map[string]any{"base_url": "https://inference.phala.com/v1",
			"response_id": "chatcmpl-2"}})
	ids, through := o.OpenRouterCalls(0)
	if len(ids) != 1 || ids[0] != "gen-1" || through != 1 {
		t.Fatal(ids, through)
	}
	if ids, _ := o.OpenRouterCalls(1); len(ids) != 0 {
		t.Fatal(ids)
	}
}

func jsonString(v any) (string, error) {
	b, err := json.Marshal(v)
	return string(b), err
}

func TestCollectPrivateStorageAndPartialEvidence(t *testing.T) {
	o, _ := newOffice(t, signer(t))
	probe := &stubSource{}
	blocked, err := o.Collect(probe)
	if err != nil || probe.calls != 0 || blocked["outcome"] != "failure" {
		t.Fatal("collection started without private storage")
	}
	reader, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	o.Private = &PrivateFiles{Dir: t.TempDir(), Recipients: []age.Recipient{reader.Recipient()}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/o/r/actions/runs":
			w.Write([]byte(`{"workflow_runs":[]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte("private-access-error"))
		}
	}))
	defer srv.Close()
	g := &collect.GitHub{Base: srv.URL, Token: "fixture", Repos: []string{"o/r"}, HTTP: srv.Client()}
	row, err := o.Collect(g)
	if err != nil || row["outcome"] != "unknown" {
		t.Fatal("missing access treated as known", err)
	}
	logged := o.Store.All()[1]
	ev := logged["evidence"].(map[string]any)
	if len(ev["issues"].([]any)) != 4 || len(ev["fetches"].([]any)) != 5 || ev["cursor"] == nil {
		t.Fatal("incomplete private evidence references")
	}
	if text, _ := jsonString(logged); strings.Contains(text, "private-access-error") {
		t.Fatal("private response leaked")
	}
	data, err := os.ReadFile(o.Private.Path(1))
	if err != nil {
		t.Fatal(err)
	}
	file, err := priv.Open(data, reader)
	if err != nil {
		t.Fatal(err)
	}
	if problems := priv.Check(file, logged); len(problems) > 0 {
		t.Fatal(problems)
	}
	if len(file["responses"].([]any)) != 2 {
		t.Fatal("identical bodies did not share an opening")
	}
}

func TestCollectBoundOpenRouterAndNoDoubleCounting(t *testing.T) {
	o, _ := newOffice(t, nil)
	appendCall := func(base, id string) {
		t.Helper()
		if _, err := o.appendEntry(map[string]any{"kind": "intent", "role": "manager", "operation": "run", "action": "model test", "outcome": "pending", "system": "inference",
			"model_call": map[string]any{"base_url": base, "response_id": id}}); err != nil {
			t.Fatal(err)
		}
	}
	const exact = "https://openrouter.ai/api/v1"
	appendCall("https://fake-openrouter.ai/api/v1", "gen-private")
	appendCall(exact, "gen-a")
	appendCall(exact, "gen-a")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/key":
			w.Write([]byte(`{"data":{"usage":0.1}}`))
		case "/generation":
			if r.URL.Query().Get("id") != "gen-a" {
				t.Error("unauthorized generation fetch")
			}
			w.Write([]byte(`{"data":{"id":"gen-a","total_cost":0.1}}`))
		default:
			t.Error("unexpected endpoint")
		}
	}))
	defer srv.Close()
	src := &collect.OpenRouter{Base: srv.URL, Key: "fixture", HTTP: srv.Client(), Calls: o.OpenRouterCalls}
	for i := 0; i < 2; i++ {
		row, err := o.Collect(src)
		if err != nil || row["outcome"] != "success" {
			t.Fatal("failed generation collection", err)
		}
		ev := row["evidence"].(map[string]any)
		generations := ev["summary"].(map[string]any)["generations"].(map[string]any)
		if generations["count"] != float64(1-i) || len(ev["fetches"].([]any)) != 2-i {
			t.Fatal("generation omitted or counted twice")
		}
		appendCall(exact, "gen-a")
	}
}
