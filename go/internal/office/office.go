// Package office is the Director loop, writing to the company log (v1, see go/internal/entry).
//
// Each decision is two entries: an `intent` (input bundle, written before the model is called)
// and a `result` (model call with receipt, and the output) that `completes` it. On startup the
// service writes an `attestation` with its signing keys and TEE identity whenever that identity
// changes.
package office

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"filippo.io/age"

	"github.com/Coeternal-LLC/director-office/go/internal/directorbrowser"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/ghapp"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/model"
	"github.com/Coeternal-LLC/director-office/go/internal/private"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
	"github.com/Coeternal-LLC/director-office/go/internal/store"
)

// Model is the Director's backend; go/internal/model.Client implements it.
type Model interface {
	Describe() map[string]any
	Complete(messages []map[string]any) (model.Call, error)
}

type Office struct {
	DirectorPages *directorbrowser.Snapshot
	CharterPath   string
	Model         Model
	Store         *store.Store
	Signer        *signing.Signer // nil outside a TEE: entries are then unsigned
	Service       map[string]any  // version, app_id, compose_hash
	Anchorer      *Anchorer       // nil: no anchoring (outside a TEE, or turned off)
	Manager       *Manager        // nil: no manager configured
	Auditor       Model           // the auditor when AuditSetup is nil; nil: the office's checks only
	AuditSetup    AuditSetup      // nil: every audit uses Auditor, with no limits
	// Private: where entries' private files go, encrypted to the record's readers. nil: private
	// values are withheld from entries and not kept anywhere.
	Private *PrivateFiles
	Guard   *private.Guard // the office's own secrets, kept out of entries and private files
	// GitHub: the App whose key the office holds (see github.go). nil: GitHub tokens are off.
	GitHub *ghapp.App
	// GitHubSetup: what the office needs to create its App and keep the key. Nil Seal: no TEE,
	// so the office will not take a key it cannot seal.
	GitHubSetup GitHubSetup
	// GitHubNames: who may hold GitHub token grants (callers and Actions OIDC rule names).
	GitHubNames []string
	mu          sync.Mutex // one entry at a time keeps the chain linear
	managerMu   sync.Mutex // serialize Manager tasks without holding the Office writer lock
	boardMu     sync.Mutex // select and decide one board review page at a time
	// screen, when set, checks each finished entry before it is signed and stored. Set only while
	// mu is held, by a public chat turn (see chat.go).
	screen func(entry.Entry) error
}

// PrivateFiles writes each entry's private file, encrypted to Recipients, as Dir/<seq>.age.
type PrivateFiles struct {
	Dir        string
	Recipients []age.Recipient
	Names      []string // the recipients as written, for /identity
}

// Path is where an entry's private file lives.
func (p *PrivateFiles) Path(seq int) string {
	return filepath.Join(p.Dir, fmt.Sprintf("%06d.age", seq))
}

func (o *Office) appendEntry(fields map[string]any) (entry.Entry, error) {
	return o.appendEntryP(fields, nil)
}

// appendEntryP appends an entry and, when part withholds anything, its private file. The office's
// own secrets are replaced in both before anything is written.
func (o *Office) appendEntryP(fields map[string]any, part *private.Part) (entry.Entry, error) {
	if cleaned, n := o.Guard.Clean(map[string]any(fields)); n > 0 {
		fields = cleaned.(map[string]any)
	}
	if fields["role"] == "manager" && (fields["action"] != ManagerTaskAction || fields["kind"] != "intent") {
		var err error
		if fields, part, err = o.redactManager(fields, part); err != nil {
			return nil, err
		}
	}
	e := map[string]any{}
	for _, f := range entry.Fields {
		e[f] = nil
	}
	prev, err := o.Store.CheckedLast()
	if err != nil {
		return nil, err
	}
	e["schema"], e["seq"] = entry.Schema, 0
	if prev != nil {
		n, ok := entry.Int(prev["seq"])
		if !ok {
			return nil, fmt.Errorf("invalid journal tip")
		}
		e["seq"] = n + 1
		e["prev_entry_sha256"] = prev["entry_sha256"]
	}
	e["time"], e["recorded_at"], e["service"] = entry.Now(), entry.Now(), o.Service
	for k, v := range fields {
		if v != nil || k != "time" {
			e[k] = v
		}
	}
	delete(e, "entry_sha256")
	delete(e, "signatures")
	plain, err := jcs.Plain(e)
	if err != nil {
		return nil, err
	}
	pe := plain.(map[string]any)
	// Bind the public, screened intent. External identifiers belong in its
	// input or the result. The independent verifier checks the same value.
	if pe["kind"] == "intent" && pe["input"] != nil {
		pe["reference"], err = jcs.Hash(pe["input"])
		if err != nil {
			return nil, err
		}
	}
	pe["entry_sha256"], pe["signatures"] = "", []any{}
	if p := entry.CheckFields(pe); len(p) > 0 {
		return nil, fmt.Errorf("refusing to write a malformed entry: %v", p)
	}
	if o.screen != nil {
		if err := o.screen(pe); err != nil {
			return nil, err
		}
	}
	var pending string
	if !part.Empty() && o.Private != nil {
		draft, _ := o.Guard.Clean(private.File("company", pe, part))
		pending, err = o.Private.Save("pending", draft.(entry.Entry))
		if err != nil {
			return nil, fmt.Errorf("cannot stage opening: %w", err)
		}
	}
	if o.Store.Managed() {
		pe, err = o.Store.Commit(pe)
		if err != nil {
			return nil, err
		}
	} else {
		if err := entry.Seal(pe, o.Signer); err != nil {
			return nil, err
		}
		if err := o.Store.Append(pe); err != nil {
			return nil, err
		}
	}
	if !part.Empty() && o.Private != nil {
		file, _ := o.Guard.Clean(private.File("company", pe, part))
		seq, _ := entry.Int(pe["seq"])
		if err := o.Private.write(o.Private.Path(seq), file.(entry.Entry)); err != nil {
			return pe, fmt.Errorf("entry %d committed, private opening pending: %w", seq, err)
		}
		_ = os.Remove(pending)
	}
	return pe, nil
}

// AttestStartup logs a fresh attestation on every boot, with a new quote. When the keys, app
// identity and service are the same as the last attestation's, the entry's action is "boot" and
// its evidence names that entry in `unchanged_since_seq`; otherwise it is "service identity".
// Restarts so show in the log, each with its own hardware quote.
func (o *Office) AttestStartup(evidence map[string]any) (entry.Entry, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	same := func(v any) []byte { // quotes differ per call, so compare keys, app identity and service
		m, _ := v.(map[string]any)
		b, _ := jcs.Marshal(map[string]any{"signing_keys": m["signing_keys"], "accounts": m["accounts"], "app": m["app"]})
		return b
	}
	action := "service identity"
	all := o.Store.All()
	for i := len(all) - 1; i >= 0; i-- {
		if all[i]["kind"] != "attestation" {
			continue
		}
		svcOld, _ := jcs.Marshal(all[i]["service"])
		svcNew, _ := jcs.Marshal(o.Service)
		if bytes.Equal(same(all[i]["evidence"]), same(evidence)) && bytes.Equal(svcOld, svcNew) {
			action = "boot"
			ev := map[string]any{}
			for k, v := range evidence {
				ev[k] = v
			}
			ev["unchanged_since_seq"] = all[i]["seq"]
			evidence = ev
		}
		break
	}
	return o.appendEntry(map[string]any{"kind": "attestation", "operation": "attest", "action": action,
		"role": "service", "system": "company log", "via": "dstack", "outcome": "success", "evidence": evidence})
}

func (o *Office) charter() (map[string]any, error) {
	text, err := os.ReadFile(o.CharterPath)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(text)
	return map[string]any{"path": filepath.Base(o.CharterPath), "sha256": hex.EncodeToString(sum[:]),
		"text": string(text)}, nil
}

// Messages is what the Director model sees: the charter as the system message and, in canonical
// JSON, the request with the office's own context as the user message.
func Messages(bundle map[string]any) ([]map[string]any, error) {
	user := map[string]any{"request": bundle["request"]}
	if oc, ok := bundle["office_context"]; ok {
		user["office_context"] = oc
	}
	req, err := jcs.Marshal(user)
	if err != nil {
		return nil, err
	}
	ch := bundle["charter"].(map[string]any)
	return []map[string]any{
		{"role": "system", "content": ch["text"]},
		{"role": "user", "content": string(req)},
	}, nil
}

// Decide records an intent, calls the Director, and records the result. The result is written
// even when the call fails, so no intent is left open unless the process dies mid-call. caller is
// the authenticated caller's name; it is recorded in the intent's input but not shown to the model.
func (o *Office) Decide(caller string, request map[string]any) (intent, result entry.Entry, err error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	ch, err := o.charter()
	if err != nil {
		return nil, nil, fmt.Errorf("reading charter: %w", err)
	}
	// The office's context goes in the bundle, so the intent records exactly what the Director saw;
	// canonical JSON first, so the hash matches what the log stores.
	oc, err := jcs.Plain(o.officeContext(request))
	if err != nil {
		return nil, nil, err
	}
	bundle := map[string]any{"charter": ch, "request": request, "caller": caller, "office_context": oc}
	ref, err := jcs.Hash(bundle)
	if err != nil {
		return nil, nil, err
	}
	d := o.Model.Describe()
	common := map[string]any{"operation": "decide", "action": "Director call", "role": "director",
		"system": d["model"], "via": d["base_url"]}
	with := func(extra map[string]any) map[string]any {
		m := map[string]any{}
		for k, v := range common {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	intent, err = o.appendEntry(with(map[string]any{"kind": "intent", "outcome": "pending", "input": bundle,
		"reference": ref}))
	if err != nil {
		return nil, nil, err
	}

	var call model.Call
	outcome, output := "failure", any(nil)
	msgs, err := Messages(bundle)
	if err == nil {
		tm, canTools := o.Model.(ToolModel)
		seq, _ := entry.Int(intent["seq"])
		if dts := o.directorTools(seq); canTools && len(dts) > 0 {
			call, err = o.directorLoop(tm, msgs, dts, seq)
		} else {
			call, err = o.Model.Complete(msgs)
		}
	}
	switch ce := err.(type) {
	case nil:
		// The provider responded. It is a decision only if the response holds an answer; the
		// receipt's status is recorded separately, since fetching one is not verifying it.
		out := model.ExtractOutput(call["response"])
		out["receipt"] = model.ReceiptStatus(call)
		outcome = "success"
		if strings.TrimSpace(entry.Str(out["content"])) == "" {
			outcome, out["problem"] = "failure", "the provider responded, but the response holds no answer"
		}
		if response, ok := call["response"].(map[string]any); ok {
			if choices, ok := response["choices"].([]any); ok && len(choices) > 0 {
				first, _ := choices[0].(map[string]any)
				if reason, ok := first["finish_reason"]; len(choices) != 1 || ok && reason != "stop" {
					outcome, out["problem"] = "failure", "incomplete or ambiguous response"
				}
			}
		}
		output = out
	case *model.CallError:
		call = ce.Call
	default:
		call = model.Call{"error": "decision unavailable"}
	}
	ref2 := call["receipt_id"]
	if ref2 == nil {
		ref2 = call["response_id"]
	}
	seq, _ := entry.Int(intent["seq"])
	result, err = o.appendEntry(with(map[string]any{"kind": "result", "outcome": outcome,
		"time": call["finished_at"], "refers_to": map[string]any{"seq": seq, "relation": "completes"},
		"reference": ref2, "output": output, "model_call": call}))
	return intent, result, err
}
