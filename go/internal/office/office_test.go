package office

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/model"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
	"github.com/Coeternal-LLC/director-office/go/internal/store"
)

// fakeModel answers each call with the next of answers, or a default decision once they run out.
type fakeModel struct {
	fail    bool
	answers []string
}

func (f *fakeModel) Describe() map[string]any {
	return map[string]any{"base_url": "https://fake/v1", "model": "fake-model", "params": map[string]any{}}
}

func (f *fakeModel) Complete(messages []map[string]any) (model.Call, error) {
	body := map[string]any{"messages": messages}
	h, _ := jcs.Hash(body)
	answer := "<think>hmm</think>DECISION: yes"
	if len(f.answers) > 0 {
		answer, f.answers = f.answers[0], f.answers[1:]
	}
	call := model.Call{"request_body": body, "request_sha256": h, "finished_at": entry.Now(),
		"response": map[string]any{"id": "chatcmpl-1", "choices": []any{map[string]any{"message": map[string]any{
			"content": answer}}}},
		"response_id": "chatcmpl-1", "receipt_id": "rcpt-1", "receipt": map[string]any{"receipt_id": "rcpt-1"}}
	if f.fail {
		call["response"], call["error"] = nil, "HTTP 500"
		return call, &model.CallError{Msg: "HTTP 500", Call: call}
	}
	return call, nil
}

func newSigner(t *testing.T, seed byte) *signing.Signer {
	slh, err := signing.NewSLHKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := signing.NewSigner(bytes.Repeat([]byte{seed}, 32), slh)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

var sharedSigner *signing.Signer

func newOffice(t *testing.T, signer *signing.Signer) (*Office, string) {
	dir := t.TempDir()
	charter := filepath.Join(dir, "CHARTER.md")
	os.WriteFile(charter, []byte("be good"), 0o644)
	st, err := store.Open(filepath.Join(dir, "data"))
	if err != nil {
		t.Fatal(err)
	}
	return &Office{CharterPath: charter, Model: &fakeModel{}, Store: st, Signer: signer,
		Service: map[string]any{"app_id": "test"}}, filepath.Join(dir, "data", "entries.jsonl")
}

// permit has the Director set operating parameters permitting these tools, each
// with the given limits.
func permit(t *testing.T, o *Office, tools map[string]any) int {
	t.Helper()
	fm := o.Model.(*fakeModel)
	fm.answers = append([]string{"DECISION: authorize"}, fm.answers...)
	_, res, err := o.Decide("test", map[string]any{"question": "Set the manager's operating parameters?",
		"context": map[string]any{"proposal": map[string]any{"kind": "operating_parameters", "tools": tools}}})
	if err != nil {
		t.Fatal(err)
	}
	seq, _ := entry.Int(res["seq"])
	return seq
}

// permitAll permits every tool of the office's manager, with no limits.
func permitAll(t *testing.T, o *Office) int {
	all := map[string]any{}
	for _, ts := range o.Manager.Toolsets {
		for _, s := range ts.Specs() {
			all[s.Name] = map[string]any{}
		}
	}
	return permit(t, o, all)
}

func signer(t *testing.T) *signing.Signer {
	if sharedSigner == nil {
		sharedSigner = newSigner(t, 7)
	}
	return sharedSigner
}

func load(t *testing.T, path string) []entry.Entry {
	l, err := entry.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func evidence(keys []signing.Key, quote string) map[string]any {
	return map[string]any{"signing_keys": keys, "app": map[string]any{"app_id": "test"}, "quote": quote}
}

func TestIntentResultChainAndSignatures(t *testing.T) {
	s := signer(t)
	o, path := newOffice(t, s)
	if e, err := o.AttestStartup(evidence(s.PublicKeys(), "q1")); e == nil || err != nil {
		t.Fatalf("first attestation not written: %v", err)
	}
	boot, err := o.AttestStartup(evidence(s.PublicKeys(), "q2"))
	if err != nil || boot["action"] != "boot" || boot["evidence"].(map[string]any)["unchanged_since_seq"] != 0.0 ||
		boot["evidence"].(map[string]any)["quote"] != "q2" {
		t.Fatalf("a reboot with the same identity should log a boot attestation with a fresh quote: %v %v", boot, err)
	}
	intent, result, err := o.Decide("test", map[string]any{"question": "a", "context": map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	if intent["kind"] != "intent" || intent["outcome"] != "pending" || intent["seq"] != 2.0 {
		t.Fatalf("intent %v %v %v", intent["kind"], intent["outcome"], intent["seq"])
	}
	if !reflect.DeepEqual(result["refers_to"], map[string]any{"seq": 2.0, "relation": "completes"}) {
		t.Fatalf("refers_to %v", result["refers_to"])
	}
	if !reflect.DeepEqual(result["output"], map[string]any{"content": "DECISION: yes", "reasoning": "hmm", "receipt": "fetched"}) {
		t.Fatalf("output %v", result["output"])
	}
	if result["reference"] != "rcpt-1" {
		t.Fatalf("reference %v", result["reference"])
	}
	log := load(t, path)
	if p := entry.VerifyChain(log, true); len(p) > 0 {
		t.Fatal(p)
	}
	if st := entry.Status(log); !reflect.DeepEqual(st, []string{"final", "final", "completed by 3", "final"}) {
		t.Fatal(st)
	}
	// What is on disk is exactly what was returned.
	if !reflect.DeepEqual(log[3], result) {
		t.Fatal("stored result differs from returned result")
	}
	// The user message is the canonical request with the office's context, exactly as the intent
	// records them, and the intent hashes its whole input bundle.
	msgs := log[3]["model_call"].(map[string]any)["request_body"].(map[string]any)["messages"].([]any)
	in := log[2]["input"].(map[string]any)
	want, _ := jcs.Marshal(map[string]any{"request": in["request"], "office_context": in["office_context"]})
	if msgs[1].(map[string]any)["content"] != string(want) || !strings.Contains(string(want), `"request":{"context":{},"question":"a"}`) {
		t.Fatalf("user message %v", msgs[1])
	}
	if oc := in["office_context"].(map[string]any); oc["operating_parameters"] == nil || oc["now"] == nil {
		t.Fatalf("office context %v", oc)
	}
	if h, _ := jcs.Hash(log[2]["input"]); h != log[2]["reference"] {
		t.Fatal("intent reference is not the hash of its input")
	}
}

func TestFailedCallStillClosesIntent(t *testing.T) {
	o, path := newOffice(t, signer(t))
	o.Model.(*fakeModel).fail = true
	_, result, err := o.Decide("test", map[string]any{"question": "a", "context": map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	if result["outcome"] != "failure" || result["output"] != nil || result["model_call"].(map[string]any)["error"] != "HTTP 500" {
		t.Fatalf("result %v %v", result["outcome"], result["model_call"])
	}
	if p := entry.VerifyChain(load(t, path), false); len(p) > 0 {
		t.Fatal(p)
	}
}

type brokenModel struct{ fakeModel }

func (b *brokenModel) Complete([]map[string]any) (model.Call, error) { return nil, errors.New("boom") }

func TestUnexpectedErrorStillClosesIntent(t *testing.T) {
	o, path := newOffice(t, nil)
	o.Model = &brokenModel{}
	_, result, err := o.Decide("test", map[string]any{"question": "a", "context": map[string]any{}})
	if err != nil || result["outcome"] != "failure" || result["model_call"].(map[string]any)["error"] != "decision unavailable" {
		t.Fatalf("%v %v", err, result)
	}
	if st := entry.Status(load(t, path)); st[0] != "completed by 1" {
		t.Fatal(st)
	}
}

func TestTamperAndWrongKeyDetected(t *testing.T) {
	o, path := newOffice(t, signer(t))
	other := newSigner(t, 8)
	o.AttestStartup(evidence(other.PublicKeys(), "")) // not the keys that sign
	o.Decide("test", map[string]any{"question": "a", "context": map[string]any{}})
	log := load(t, path)
	p := entry.VerifyChain(log, true)
	has := func(p []string, s string) bool {
		for _, x := range p {
			if bytes.Contains([]byte(x), []byte(s)) {
				return true
			}
		}
		return false
	}
	if !has(p, "ssh-ed25519 key not attested") || !has(p, "slh-dsa-sha2-128s key not attested") {
		t.Fatal(p)
	}
	log[2]["output"].(map[string]any)["content"] = "DECISION: no"
	if !has(entry.VerifyChain(log, false), "seq 2: hash mismatch") {
		t.Fatal("tampering not detected")
	}
}

func TestEachAlgorithmCheckedOnItsOwn(t *testing.T) {
	s := signer(t)
	o, path := newOffice(t, s)
	o.AttestStartup(evidence(s.PublicKeys(), ""))
	o.Decide("test", map[string]any{"question": "a", "context": map[string]any{}})
	log := load(t, path)
	if p := entry.VerifyChain(log, true); len(p) > 0 {
		t.Fatal(p)
	}
	sigs := log[2]["signatures"].([]any)
	borrowed := log[1]["signatures"].([]any)[1].(map[string]any)["sig"] // SLH-DSA signature from another entry
	sigs[1].(map[string]any)["sig"] = borrowed
	want := []string{"seq 2: slh-dsa-sha2-128s signature invalid", "seq 2: no valid slh-dsa-sha2-128s signature"}
	if p := entry.VerifyChain(log, true); !reflect.DeepEqual(p, want) {
		t.Fatal(p)
	}
	log[2]["signatures"] = sigs[:1] // dropping an algorithm is caught too
	if p := entry.VerifyChain(log, true); !reflect.DeepEqual(p, want[1:]) {
		t.Fatal(p)
	}
}

func TestUnsignedOutsideTEE(t *testing.T) {
	o, path := newOffice(t, nil)
	o.Decide("test", map[string]any{"question": "a", "context": map[string]any{}})
	log := load(t, path)
	if p := entry.VerifyChain(log, false); len(p) > 0 {
		t.Fatal(p)
	}
	for _, e := range log {
		if len(e["signatures"].([]any)) != 0 {
			t.Fatal("signed outside a TEE")
		}
	}
	if p := entry.VerifyChain(log, true); len(p) == 0 {
		t.Fatal("unsigned log passed a signature check")
	}
}

func TestTornLastLineIsCutAndChainContinues(t *testing.T) {
	o, path := newOffice(t, nil)
	o.Decide("test", map[string]any{"question": "a", "context": map[string]any{}})
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	f.Write([]byte(`{"schema":"coeternal.comp`)) // crash mid-write
	f.Close()
	st, err := store.Open(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	o.Store = st
	o.Decide("test", map[string]any{"question": "b", "context": map[string]any{}})
	if p := entry.VerifyChain(load(t, path), false); len(p) > 0 || st.Len() != 4 {
		t.Fatal(p, st.Len())
	}
}

func TestEmptyAnswerIsAFailure(t *testing.T) {
	o, _ := newOffice(t, signer(t))
	o.Model = &fakeModel{answers: []string{"<think>thinking only</think>"}}
	_, result, err := o.Decide("rachel", map[string]any{"question": "q"})
	if err != nil {
		t.Fatal(err)
	}
	out := result["output"].(map[string]any)
	if result["outcome"] != "failure" || out["problem"] == nil || out["receipt"] != "fetched" {
		t.Fatalf("result %v %v", result["outcome"], out)
	}
}
