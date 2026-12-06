// Package office is the Director loop, writing to the company log (v1, see internal/entry).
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

	"github.com/Coeternal-LLC/director-office/internal/entry"
	"github.com/Coeternal-LLC/director-office/internal/jcs"
	"github.com/Coeternal-LLC/director-office/internal/model"
	"github.com/Coeternal-LLC/director-office/internal/signing"
	"github.com/Coeternal-LLC/director-office/internal/store"
)

// Model is the Director's backend; internal/model.Client implements it.
type Model interface {
	Describe() map[string]any
	Complete(messages []map[string]any) (model.Call, error)
}

type Office struct {
	CharterPath string
	Model       Model
	Store       *store.Store
	Signer      *signing.Signer // nil outside a TEE: entries are then unsigned
	Service     map[string]any  // version, app_id, compose_hash
	Anchorer    *Anchorer       // nil: no anchoring (outside a TEE, or turned off)
	Manager     *Manager        // nil: no manager configured
	mu          sync.Mutex      // one entry at a time keeps the chain linear
}

func (o *Office) appendEntry(fields map[string]any) (entry.Entry, error) {
	e := map[string]any{}
	for _, f := range entry.Fields {
		e[f] = nil
	}
	prev := o.Store.Last()
	e["schema"], e["seq"] = entry.Schema, 0
	if prev != nil {
		e["seq"] = o.Store.Len()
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
	pe["entry_sha256"], pe["signatures"] = "", []any{}
	if p := entry.CheckFields(pe); len(p) > 0 {
		return nil, fmt.Errorf("refusing to write a malformed entry: %v", p)
	}
	if err := entry.Seal(pe, o.Signer); err != nil {
		return nil, err
	}
	return pe, o.Store.Append(pe)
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

// Messages is what the Director model sees: the charter as the system message and the request,
// in canonical JSON, as the user message.
func Messages(bundle map[string]any) ([]map[string]any, error) {
	req, err := jcs.Marshal(bundle["request"])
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
	bundle := map[string]any{"charter": ch, "request": request, "caller": caller}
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
		call, err = o.Model.Complete(msgs)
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
		output = out
	case *model.CallError:
		call = ce.Call
	default:
		call = model.Call{"error": err.Error()}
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
