package office

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/approval"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/gateway"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/tools"
	gatewaytools "github.com/Coeternal-LLC/director-office/go/internal/toolsets/gateway"
)

// The stock binary has separate tests in internal/gateway. This fixture
// impersonates only its local intake so that the Manager's proof check can
// be challenged with mismatched and missing signed results.
func TestGatewayManagerOutcomes(t *testing.T) {
	type obj = map[string]any
	o, _ := newOffice(t, signer(t))
	if _, err := o.AttestStartup(evidence(o.Signer.PublicKeys(), "synthetic")); err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("d", 64)
	h := sha256.Sum256([]byte(token))
	holder := hex.EncodeToString(h[:])
	cfg := gateway.Settings{Origin: "http://127.0.0.1:9191", Account: "merch"}
	scopes := cfg.Routes()
	o.Service["gateway"] = scopes
	var count atomic.Int32
	var readSeq, writeSeq int
	var draftBody []byte
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("wrong manager credential")
			w.WriteHeader(403)
			return
		}
		switch count.Add(1) {
		case 1, 2:
			if r.Method != "GET" || r.RequestURI != "/catalog" || r.Header.Get("X-Office-Approval") != fmt.Sprint(readSeq) {
				t.Error("wrong catalog request")
			}
			reply := obj{"items": []any{"A", "B"}, "private": "never-return-this"}
			input := obj{"authorization_seq": readSeq, "authorization_sha256": o.Store.All()[readSeq]["entry_sha256"],
				"manager_sha256": holder, "scope_sha256": scopes["catalog"].(obj)["scope_sha256"], "operation_id": nil, "body_sha256": nil}
			ref, _ := jcs.Hash(input)
			intent, err := o.append(obj{"kind": "intent", "role": "service", "system": "gateway", "via": "caddy",
				"operation": "read", "action": "gateway request", "outcome": "pending", "input": input, "reference": ref})
			if err != nil {
				t.Error(err)
				w.WriteHeader(502)
				return
			}
			hash, _ := jcs.Hash(reply)
			_, err = o.append(obj{"kind": "result", "role": "service", "system": "gateway", "via": "caddy",
				"operation": "read", "action": "gateway request", "outcome": "success",
				"refers_to": obj{"seq": intent["seq"], "relation": "completes"},
				"output":    obj{"intent_sha256": intent["entry_sha256"], "operation_id": nil, "receipt_sha256": hash}})
			if err != nil {
				t.Error(err)
				w.WriteHeader(502)
				return
			}
			if count.Load() == 2 {
				reply["items"] = []any{"altered"}
			}
			_ = json.NewEncoder(w).Encode(obj{"intent_seq": intent["seq"], "result": reply})
		case 3:
			b, _ := io.ReadAll(r.Body)
			if r.Method != "POST" || r.RequestURI != "/draft" || r.Header.Get("X-Office-Approval") != fmt.Sprint(writeSeq) ||
				string(b) != string(draftBody) {
				t.Error("draft request differed from grant")
			}
			http.Error(w, "never-return-this", 502)
		default:
			http.Error(w, "never-return-this", 403)
		}
	}))
	defer mock.Close()
	tool, err := gatewaytools.New(mock.Listener.Addr().String(), token)
	if err != nil {
		t.Fatal(err)
	}
	tool.(tools.UsesLog).UseLog(o.Store)
	brief := filepath.Join(t.TempDir(), "brief")
	if err := os.WriteFile(brief, []byte("Fixture only"), 0600); err != nil {
		t.Fatal(err)
	}
	o.Manager = &Manager{Toolsets: []tools.Toolset{tool}, BriefPath: brief, MaxSteps: 2}
	limits := obj{}
	for _, key := range []string{"catalog", "draft"} {
		limits["gateway_"+key] = obj{"manager_sha256": holder, "scope_sha256": scopes[key].(obj)["scope_sha256"]}
	}
	permit(t, o, limits)
	approve := func(key string) int {
		route := scopes[key].(obj)
		prop := obj{"kind": "gateway_grant", "scope": route["scope"], "scope_sha256": route["scope_sha256"],
			"manager_sha256": holder, "operation_id": nil, "body_sha256": nil, "expires_at": "2099-01-01T00:00:00.000Z"}
		if key == "draft" {
			body := obj{"artwork": "card", "shop": "merch", "publish": false, "variants": []any{"A"}}
			draftBody, _ = jcs.Marshal(body)
			prop["body"] = body
			prop["body_sha256"], _ = jcs.Hash(body)
			prop["operation_id"] = strings.Repeat("e", 64)
		}
		o.Model.(*fakeModel).answers = []string{"DECISION: authorize"}
		_, row, err := o.Decide("test", obj{"question": "permit fixture?", "context": obj{"proposal": prop}})
		if err != nil {
			t.Fatal(err)
		}
		n, _ := entry.Int(row["seq"])
		return n
	}
	readSeq, writeSeq = approve("catalog"), approve("draft")
	readArgs := fmt.Sprintf(`{"authorization_seq":%d}`, readSeq)
	writeArgs := fmt.Sprintf(`{"authorization_seq":%d}`, writeSeq)
	model, seen := scriptedModel(t, []obj{
		{"role": "assistant", "tool_calls": []any{
			toolCall("one", "gateway_catalog", readArgs), toolCall("two", "gateway_catalog", readArgs),
			toolCall("three", "gateway_draft", writeArgs), toolCall("four", "gateway_catalog", readArgs)}},
		{"role": "assistant", "content": "Fixture complete."},
	})
	o.Manager.Model = model
	_, _, err = o.ManagerTask("test", "Use the fixture.", nil)
	if err != nil {
		t.Fatal(err)
	}
	if count.Load() != 4 {
		t.Fatalf("expected four Manager requests, got %d", count.Load())
	}
	history := o.Store.All()
	var got []string
	for _, e := range history {
		if e["kind"] != "result" || !strings.HasPrefix(entry.Str(e["action"]), managerToolPrefix) {
			continue
		}
		got = append(got, entry.Str(e["outcome"]))
		b, _ := json.Marshal(e)
		if strings.Contains(string(b), "never-return-this") || strings.Contains(string(b), token) {
			t.Fatal("private output reached log")
		}
	}
	if strings.Join(got, ",") != "success,unknown,unknown,failure" {
		t.Fatalf("unexpected Manager outcomes %v", got)
	}
	raw, _ := json.Marshal(*seen)
	if strings.Contains(string(raw), "never-return-this") || strings.Contains(string(raw), "altered") || strings.Contains(string(raw), token) {
		t.Fatal("unverified data reached Manager")
	}
	if p := entry.VerifyChain(history, true); len(p) != 0 {
		t.Fatal("invalid signed fixture")
	}
}

func TestGatewayDirectorAndChatBoundaries(t *testing.T) {
	o, _ := newOffice(t, nil)
	ts, err := gatewaytools.New("127.0.0.1:9191", strings.Repeat("d", 64))
	if err != nil {
		t.Fatal(err)
	}
	o.Manager = &Manager{Toolsets: []tools.Toolset{ts}}
	routes := (&gateway.Settings{Account: "test", Origin: "http://127.0.0.1:8282"}).Routes()
	o.Service["gateway"] = routes
	docs := o.toolDocs(map[string]any{"tools": map[string]any{"gateway_catalog": nil}})
	named := docs["named"].(map[string]any)
	info := named["gateway_catalog"].(map[string]any)
	if info["scope"] == nil || info["limits_enforced_by_code"] == nil || len(docs["not_listed"].([]string)) != 1 {
		t.Fatal("missing or duplicate gateway docs")
	}
	if len(approval.KindRules("gateway_grant")) != 4 || len(approval.KindRules("gateway_revoke")) != 1 {
		t.Fatal("missing gateway guidance")
	}
	for _, t1 := range o.directorTools(0) {
		if strings.HasPrefix(t1.spec.Name, "gateway_") {
			t.Fatal("Director injected Manager-only gateway")
		}
	}
	if chatToolNames["gateway_catalog"] || chatToolNames["gateway_draft"] {
		t.Fatal("public chat exposed Manager tools")
	}
}

func TestGatewayTaskChecksCurrentManagerAndParameters(t *testing.T) {
	o, _ := newOffice(t, nil)
	p := map[string]any{"gateway_catalog": map[string]any{}}
	current := func() (int, entry.Entry) {
		params := permit(t, o, p)
		input := map[string]any{"manager_id": "one", "operating_parameters": map[string]any{"in_force": true, "seq": params}}
		hash, _ := jcs.Hash(input)
		task, err := o.append(entry.Entry{"kind": "intent", "operation": "run", "action": ManagerTaskAction,
			"role": "manager", "outcome": "pending", "input": input, "reference": hash})
		if err != nil {
			t.Fatal(err)
		}
		seq, _ := entry.Int(task["seq"])
		intent := entry.Entry{"input": map[string]any{"parameters_seq": float64(params)}}
		if !o.managerDelegationCurrent(seq, intent) {
			t.Fatal("unexpected refusal")
		}
		return seq, intent
	}
	seq, intent := current()
	permit(t, o, p)
	if o.managerDelegationCurrent(seq, intent) {
		t.Fatal("identical reissue revived old task")
	}
	seq, intent = current()
	o.Model.(*fakeModel).answers = []string{"DECISION: replace"}
	_, _, err := o.Decide("test", map[string]any{"question": "retain or replace?", "context": map[string]any{"review_of": map[string]any{"manager_id": "one", "to_seq": seq}}})
	if err != nil {
		t.Fatal(err)
	}
	if o.managerDelegationCurrent(seq, intent) {
		t.Fatal("replaced manager continued")
	}
}

type browserShadow struct{ shadow }

func (browserShadow) Specs() []tools.Spec {
	return []tools.Spec{{Name: "director_browse_public", Operation: "read"}}
}

func TestGatewayReservedBrowserName(t *testing.T) {
	o, _ := newOffice(t, nil)
	o.Manager = &Manager{Toolsets: []tools.Toolset{browserShadow{}}}
	for _, tool := range o.directorTools(0) {
		if tool.spec.Name == "director_browse_public" {
			t.Fatal("Manager plugin injected a Director-only browser tool")
		}
	}
}
