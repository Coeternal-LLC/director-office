package routing

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/model"
	"github.com/Coeternal-LLC/director-office/go/internal/office"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
	"github.com/Coeternal-LLC/director-office/go/internal/store"
)

type object = map[string]any

const (
	charterText  = "the approved test charter"
	directSecret = "fixture-direct"
	relaySecret  = "fixture-relay"
	answer       = `{"model":"fixed","provider":"Phala","id":"reply","choices":[{"message":{"content":"synthetic answer"}}]}`
)

type fixture struct {
	home, charter      string
	authority, witness ed25519.PrivateKey
	ep                 model.Endpoint
	p                  plan
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func public(key ed25519.PrivateKey) string {
	return signing.PublicKeyLine(key.Public().(ed25519.PublicKey), "")
}

func storeSigned(t *testing.T, path, ns string, body any, key ed25519.PrivateKey) {
	t.Helper()
	raw, err := jcs.Marshal(body)
	must(t, err)
	sig := signing.SSHSign(key, ns, raw)
	doc, err := jcs.Marshal(object{"body": body, "signature": sig})
	must(t, err)
	file, err := os.CreateTemp(filepath.Dir(path), ".signed-")
	must(t, err)
	_, err = file.Write(doc)
	must(t, err)
	must(t, file.Close())
	must(t, os.Rename(file.Name(), path))
}

func setup(t *testing.T, first string) *fixture {
	t.Helper()
	home := t.TempDir()
	must(t, os.Chmod(home, 0700))
	f := &fixture{home: home, charter: filepath.Join(home, "charter")}
	var err error
	_, f.authority, err = ed25519.GenerateKey(rand.Reader)
	must(t, err)
	_, f.witness, err = ed25519.GenerateKey(rand.Reader)
	must(t, err)
	must(t, os.WriteFile(f.charter, []byte(charterText), 0600))
	f.ep = model.Endpoint{BaseURL: directURL, APIKey: directSecret, Model: "fixed", Timeout: 2 * time.Second, Params: object{
		"seed": 42.0, "temperature": 0.0, "provider": object{"aci_verified": true},
	}}
	params, err := jcs.Hash(f.ep.Params)
	must(t, err)
	now := time.Now().Unix()
	f.p = plan{Schema: "coeternal.director-routes/v1", Principal: "Creator", Director: f.ep.Model,
		Weights: strings.Repeat("b", 64), CapEvidence: strings.Repeat("c", 64), Charter: sha([]byte(charterText)),
		Params: params, DirectKey: sha([]byte(directSecret)), RelayKey: sha([]byte(relaySecret)),
		Witness: public(f.witness), First: first, IssuedAt: now - 1, Expires: now + 120}
	f.save(t)
	return f
}

func (f *fixture) save(t *testing.T) {
	storeSigned(t, filepath.Join(f.home, "routes.json"), policyNS, f.p, f.authority)
}
func (f *fixture) settings() map[string]string {
	return map[string]string{"DIRECTOR_ROUTES": f.home, "DIRECTOR_RELAY_API_KEY": relaySecret, "DIRECTOR_ROUTE_AUTHORITY": public(f.authority)}
}
func (f *fixture) local(t *testing.T, server string) *routes {
	t.Helper()
	ep := f.ep
	ep.BaseURL = server + "/direct"
	r, err := newRoutes(ep, relaySecret, server+"/relay", f.home, f.charter, public(f.authority), 2*time.Second)
	must(t, err)
	return r
}

func messages() []object {
	return []object{{"role": "system", "content": charterText}, {"role": "user", "content": "fixture"}}
}

type completion struct {
	call model.Call
	err  error
}

// Only the test harness owns the separate witness key. Production sees
// public verification material and an atomic file exchange.
func (f *fixture) witnessed(t *testing.T, r *routes, mode string) completion {
	t.Helper()
	return f.runWithProof(t, r, mode, func() (model.Call, error) {
		return r.CompleteWith(messages(), object{"tools": []any{}, "tool_choice": "auto"})
	})
}

func (f *fixture) runWithProof(t *testing.T, r *routes, mode string, invoke func() (model.Call, error)) completion {
	t.Helper()
	done := make(chan completion, 1)
	go func() {
		c, err := invoke()
		done <- completion{c, err}
	}()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case outcome := <-done:
			t.Fatalf("returned before independent evidence: %v", outcome.err)
		case <-deadline:
			t.Fatal("no evidence request")
		case <-time.After(2 * time.Millisecond):
		}
		files, err := filepath.Glob(filepath.Join(f.home, "*.request"))
		must(t, err)
		if len(files) == 0 {
			continue
		}
		path := files[0]
		meta, err := os.Stat(path)
		must(t, err)
		raw, err := os.ReadFile(path)
		must(t, err)
		if meta.Mode().Perm() != 0600 || filepath.Base(path) != sha(raw)+".request" ||
			bytes.Contains(raw, []byte("synthetic answer")) || bytes.Contains(raw, []byte(charterText)) {
			t.Fatal("unsafe witness request")
		}
		v, err := jcs.Decode(raw)
		must(t, err)
		binding := v.(object)
		if binding["policy"] != r.digest || binding["model"] != "fixed" || binding["weights_sha256"] != f.p.Weights ||
			binding["charter_sha256"] != f.p.Charter || binding["response_id"] != "reply" || !validDigest.MatchString(binding["nonce"].(string)) {
			t.Fatal("incomplete binding")
		}
		proof := object{"binding": binding, "verified": true, "evidence_sha256": strings.Repeat("d", 64)}
		key := f.witness
		switch mode {
		case "wrong-authority":
			key = f.authority
		case "different-call":
			binding["request_sha256"] = strings.Repeat("0", 64)
		case "negative":
			proof["verified"] = false
		case "halt":
			must(t, os.WriteFile(filepath.Join(f.home, "halt"), nil, 0600))
		case "rotate":
			f.p.Weights = strings.Repeat("e", 64)
			f.save(t)
		}
		storeSigned(t, strings.TrimSuffix(path, ".request")+".proof", proofNS, proof, key)
		select {
		case got := <-done:
			return got
		case <-deadline:
			t.Fatal("no proof result")
		}
	}
}

func TestDirectorUsesPinnedRequestAndIndependentEvidence(t *testing.T) {
	for _, tc := range []struct {
		first  string
		status int
	}{
		{"direct", 200}, {"direct", 429}, {"direct", 503}, {"relay", 200},
	} {
		t.Run(tc.first+"-"+http.StatusText(tc.status), func(t *testing.T) {
			f := setup(t, tc.first)
			sent := make(chan object, 3)
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				route := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/"), "/chat/completions")
				wantKey := directSecret
				provider := object{"aci_verified": true}
				if route == "relay" {
					wantKey = relaySecret
					provider = object{"only": []any{"phala"}, "require_parameters": true, "allow_fallbacks": false, "data_collection": "deny"}
				}
				if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer "+wantKey {
					t.Error("wrong route credential")
				}
				raw, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
					return
				}
				value, err := jcs.Decode(raw)
				body, ok := value.(object)
				if err != nil || !ok || !reflect.DeepEqual(body["provider"], provider) {
					t.Error("provider constraints changed")
					return
				}
				sent <- body
				if tc.status != 200 && route == "direct" {
					w.WriteHeader(tc.status)
					io.WriteString(w, `{"error":{"message":"busy"}}`)
					return
				}
				io.WriteString(w, answer)
			}))
			defer s.Close()
			r := f.local(t, s.URL)
			got := f.witnessed(t, r, "valid")
			must(t, got.err)
			route := tc.first
			one := <-sent
			if tc.status != 200 {
				route = "relay"
				second := <-sent
				delete(one, "provider")
				delete(second, "provider")
				if !reflect.DeepEqual(one, second) {
					t.Fatal("different inputs on the second request")
				}
				prior := got.call["prior_attempt"].(object)
				if prior["route"] != "direct" || prior["http_status"] != float64(tc.status) || prior["response"] != nil || prior["availability_refusal"] != true {
					t.Fatal("prior attempt omitted")
				}
			}
			if len(sent) != 0 || got.call["route"] != route || got.call["route_policy"] != r.digest ||
				model.ExtractOutput(got.call["response"])["content"] != "synthetic answer" {
				t.Fatal("unconfirmed answer")
			}
			trace := got.call["route_verification"].(object)
			body := trace["evidence"].(object)
			binding := body["binding"].(object)
			response, _ := jcs.Hash(got.call["response"])
			receipt, _ := jcs.Hash(got.call["receipt"])
			if binding["request_sha256"] != got.call["request_sha256"] || binding["response_sha256"] != response ||
				binding["receipt_sha256"] != receipt || binding["route"] != route || body["verified"] != true || trace["signature"] == nil {
				t.Fatal("incomplete evidence")
			}
			traceBytes, err := jcs.Marshal(got.call)
			must(t, err)
			if bytes.Contains(traceBytes, []byte(relaySecret)) || bytes.Contains(traceBytes, []byte(directSecret)) {
				t.Fatal("credential in trace")
			}
		})
	}
}

func TestNoSecondAnswerOrDirectFallback(t *testing.T) {
	for _, tc := range []struct {
		name, first string
		status      int
		body        string
	}{
		{"relay-busy", "relay", 503, "{}"},
		{"relay-throttled", "relay", 429, "{}"},
		{"wrong-provider", "relay", 200, strings.Replace(answer, "Phala", "other", 1)},
		{"wrong-model", "direct", 200, strings.Replace(answer, "fixed", "other", 1)},
		{"ambiguous", "direct", 503, answer},
		{"unauthorized", "direct", 401, "{}"},
		{"malformed", "direct", 503, "unavailable"},
		{"id", "direct", 429, `{"id":"reply"}`},
		{"nested-id", "direct", 503, `{"error":{"id":"reply"}}`},
		{"nested-answer", "direct", 503, `{"error":{"message":"busy","metadata":{"id":"reply"}}}`},
		{"nested-code", "direct", 503, `{"error":{"message":"busy","code":{"choices":[]}}}`},
		{"malformed-refusal", "direct", 503, `{"error":false}`},
		{"receipt", "direct", 503, "{}"},
		{"timeout", "direct", 200, answer},
		{"no-proof", "direct", 200, answer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var attempts atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempts.Add(1)
				if r.URL.Path != "/"+tc.first+"/chat/completions" {
					t.Error("unexpected route")
				}
				if tc.name == "timeout" {
					time.Sleep(60 * time.Millisecond)
				}
				if tc.name == "receipt" {
					w.Header().Set("x-receipt-id", "held")
				}
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.body)
			}))
			defer s.Close()
			f := setup(t, tc.first)
			if tc.name == "timeout" {
				f.ep.Timeout = 25 * time.Millisecond
			}
			r := f.local(t, s.URL)
			r.wait = time.Millisecond
			call, err := r.Complete(messages())
			var failure *model.CallError
			if !errors.As(err, &failure) || call["response"] != nil || failure.Call["route"] != tc.first ||
				call["route_verification"] != nil || attempts.Load() != 1 {
				t.Fatal("unconfirmed response or retry", err)
			}
		})
	}
}

func TestWitnessMismatchAndWithdrawal(t *testing.T) {
	for _, mode := range []string{"wrong-authority", "different-call", "negative", "halt", "rotate"} {
		t.Run(mode, func(t *testing.T) {
			var attempts atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempts.Add(1)
				io.WriteString(w, answer)
			}))
			defer s.Close()
			f := setup(t, "direct")
			r := f.local(t, s.URL)
			got := f.witnessed(t, r, mode)
			if got.err == nil || got.call["response"] != nil || got.call["withheld_sha256"] == nil || attempts.Load() != 1 {
				t.Fatal("unverified response released")
			}
		})
	}
}

func TestValidateSettingsAndFiles(t *testing.T) {
	var empty = func(string) string { return "" }
	c, err := Director(model.Endpoint{}, "", empty)
	must(t, err)
	if _, ok := c.(*model.Client); !ok {
		t.Error("ordinary single endpoint changed")
	}
	for _, mode := range []string{"valid", "missing-key", "shared", "unsupported-machine", "base", "expired", "witness", "credential", "params", "director", "extra", "wrong-signer", "public", "hardlink", "symlink", "missing-policy"} {
		t.Run(mode, func(t *testing.T) {
			f := setup(t, "relay")
			env := f.settings()
			path := filepath.Join(f.home, "routes.json")
			switch mode {
			case "missing-key":
				delete(env, "DIRECTOR_RELAY_API_KEY")
			case "shared":
				env["MANAGER_API_KEY"] = relaySecret
			case "unsupported-machine":
				env["DIRECTOR_MACHINE"] = f.home
			case "base":
				f.ep.BaseURL = "https://other.test"
			case "expired":
				f.p.Expires = time.Now().Unix()
				f.save(t)
			case "witness":
				f.p.Witness = public(f.authority) + " another-label"
				f.save(t)
			case "credential":
				env["DIRECTOR_RELAY_API_KEY"] = "different"
			case "params":
				f.ep.Params["seed"] = 1
			case "director":
				f.ep.Model = "other"
			case "extra":
				obj, err := jcs.Plain(f.p)
				must(t, err)
				obj.(object)["fallback"] = true
				storeSigned(t, path, policyNS, obj, f.authority)
			case "wrong-signer":
				storeSigned(t, path, policyNS, f.p, f.witness)
			case "public":
				must(t, os.Chmod(path, 0644))
			case "hardlink":
				must(t, os.Link(path, path+".copy"))
			case "symlink":
				must(t, os.Rename(path, path+".old"))
				must(t, os.Symlink(path+".old", path))
			case "missing-policy":
				must(t, os.Remove(path))
			}
			got, err := Director(f.ep, f.charter, func(k string) string { return env[k] })
			if mode != "valid" {
				if err == nil || got != nil {
					t.Error("invalid setup returned a client")
				}
				return
			}
			must(t, err)
			if _, ok := got.(office.ToolModel); !ok || got.Describe()["preferred_route"] != "relay" ||
				got.Describe()["alternate_base"] != relayURL {
				t.Fatal("missing pinned route or tool support")
			}
		})
	}
}

func TestBlockChangedInstructionsAndProcedureBeforeDispatch(t *testing.T) {
	var attempts atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		http.Error(w, "unexpected", 500)
	}))
	defer s.Close()
	f := setup(t, "direct")
	r := f.local(t, s.URL)
	if _, err := r.CompleteWith(messages(), object{"model": "different"}); err == nil {
		t.Fatal("model override allowed")
	}
	changed := messages()
	changed[0]["content"] = "replacement"
	if _, err := r.Complete(changed); err == nil {
		t.Fatal("substituted instructions")
	}
	must(t, os.WriteFile(f.charter, []byte("changed"), 0600))
	if _, err := r.Complete(messages()); err == nil {
		t.Fatal("changed charter")
	}
	must(t, os.WriteFile(f.charter, []byte(charterText), 0600))
	must(t, os.WriteFile(filepath.Join(f.home, "halt"), nil, 0600))
	if _, err := r.Complete(messages()); err == nil || attempts.Load() != 0 {
		t.Fatal("unexpected provider request")
	}
}

func TestDirectorOfficeUsesVerifiedAnswersOnly(t *testing.T) {
	for _, mode := range []string{"valid", "different-call"} {
		t.Run(mode, func(t *testing.T) {
			f := setup(t, "direct")
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.WriteString(w, answer)
			}))
			defer s.Close()
			backend := f.local(t, s.URL)
			st, err := store.Open(t.TempDir())
			must(t, err)
			o := office.Office{CharterPath: f.charter, Store: st, Model: backend, Service: object{"app_id": "test"}}
			got := f.runWithProof(t, backend, mode, func() (model.Call, error) {
				_, result, err := o.Decide("fixture", object{"question": "Review this fictional request."})
				return result, err
			})
			must(t, got.err)
			if issues := entry.VerifyChain(st.All(), false); len(issues) != 0 {
				t.Fatal(issues)
			}
			call, ok := got.call["model_call"].(object)
			if !ok || call["route"] != "direct" || call["route_policy"] != backend.digest {
				t.Fatal("routing trace missing")
			}
			if mode == "valid" {
				if got.call["outcome"] != "success" || call["route_verification"] == nil || got.call["output"].(object)["content"] != "synthetic answer" {
					t.Fatal("verified answer lost")
				}
			} else {
				raw, err := jcs.Marshal(st.All())
				must(t, err)
				if got.call["outcome"] != "failure" || call["withheld_sha256"] == nil || bytes.Contains(raw, []byte("synthetic answer")) {
					t.Fatal("unverified answer in company record")
				}
			}
		})
	}
}

func TestIsolatedMachineNeedsTwoWitnesses(t *testing.T) {
	f := setup(t, "machine")
	sent := make(chan bool, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { sent <- true; io.WriteString(w, answer) }))
	defer srv.Close()
	der := srv.Certificate().Raw
	f.ep.BaseURL = srv.URL + "/v1"
	delete(f.ep.Params, "provider")
	f.p.Params, _ = jcs.Hash(f.ep.Params)
	f.p.Machine, f.p.Certificate, f.p.RelayKey = f.ep.BaseURL, sha(der), ""
	f.save(t)
	r, err := machine(f.ep, der, f.home, f.charter, public(f.authority))
	must(t, err)
	r.wait = time.Second
	if _, err = machine(f.ep, []byte("wrong"), f.home, f.charter, public(f.authority)); err == nil {
		t.Fatal("certificate substitution")
	}
	env := f.settings()
	delete(env, "DIRECTOR_RELAY_API_KEY")
	env["DIRECTOR_MACHINE"] = f.charter
	if _, err = Director(f.ep, f.charter, func(k string) string { return env[k] }); err == nil {
		t.Fatal("loopback production machine")
	}
	done := make(chan completion, 1)
	go func() { v, e := r.Complete(messages()); done <- completion{v, e} }()
	for _, kind := range []string{"coeternal.machine-ready/v1", "coeternal.director-result/v1"} {
		deadline := time.Now().Add(2 * time.Second)
		for {
			if time.Now().After(deadline) {
				t.Fatal("witness timed out", kind)
			}
			files, _ := filepath.Glob(filepath.Join(f.home, "*.request"))
			if len(files) == 0 {
				time.Sleep(time.Millisecond)
				continue
			}
			raw, err := os.ReadFile(files[0])
			must(t, err)
			body, err := jcs.Decode(raw)
			must(t, err)
			if body.(object)["schema"] != kind || kind == "coeternal.machine-ready/v1" && len(sent) != 0 {
				t.Fatal("sent before readiness")
			}
			must(t, os.Remove(files[0]))
			storeSigned(t, filepath.Join(f.home, sha(raw)+".proof"), proofNS, object{"binding": body, "verified": true, "evidence_sha256": sha(raw)}, f.witness)
			break
		}
	}
	result := <-done
	if result.err != nil || len(sent) != 1 || result.call["machine_ready"] == nil || result.call["route_verification"] == nil {
		t.Fatal("machine", result.err)
	}
}
