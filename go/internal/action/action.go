// Package action connects a typed provider adapter to the Office writer.
// A handler builds the exact request before asking Run to reserve it.
// Only the callback may cause an effect. Its argument is stable across restarts.
package action

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync/atomic"

	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

// Plan binds one immutable operation. Key, when present, is a lowercase
// SHA-256 of the underlying obligation, independent of later authorizations.
// Amount is the maximum commitment including fees in the given integer unit.
type Plan struct {
	Capability, Company, Account, Operation, Unit, Key string
	Amount                                             int64
	Payload                                            any
}

type Run func(Plan, func(id string) (any, error)) (any, error)
type Handler func(context.Context, json.RawMessage, Run) (any, error)

// Archive runs before a commitment or receipt can be signed. The server
// requires a durable encrypted sink. Unmounted adapter tests use Execute.
type Archive func(map[string]any) error

type key struct{}
type ticket struct {
	current func() bool
	id      string
	seq     int
	expires int64
	active  atomic.Bool
	call    Call
}

// Expiry is the signed upper time bound in Unix seconds. It is useful
// for budgeting cleanup, but cannot replace a fresh Check.
func Expiry(ctx context.Context) int64 {
	t, _ := ctx.Value(key{}).(*ticket)
	if t == nil || !t.active.Load() {
		return 0
	}
	return t.expires
}

// Check is valid only inside the admitted callback. Repeat immediately
// before dispatch after slow reads or a remote challenge.
func Check(ctx context.Context, id string) error {
	return check(ctx, id, "check")
}

// CheckCleanup is for the bound card closure or logout and its readback only.
// The trusted adapter must restrict the target and method to that cleanup.
func CheckCleanup(ctx context.Context, id string) error {
	return check(ctx, id, "cleanup")
}

func check(ctx context.Context, id, mode string) error {
	t, _ := ctx.Value(key{}).(*ticket)
	if t == nil || !t.active.Load() || !t.current() || id != t.id || ctx.Err() != nil {
		return denied
	}
	if err := t.call("operation", object{"mode": mode, "id": id, "seq": t.seq}, nil); err != nil {
		return err
	}
	if !t.active.Load() || ctx.Err() != nil || !t.current() {
		return denied
	}
	return nil
}

type object = map[string]any
type Call func(string, any, any) error

var denied = errors.New("invalid operation")

// Execute runs one synchronous adapter. Only the core issues a reservation.
// The operator gets the original private plan to compare against its digest.
func Execute(ctx context.Context, raw []byte, handlers map[string]Handler, call Call, permit func(string) bool) (any, error) {
	return Archive(nil).Execute(ctx, raw, handlers, call, permit)
}

func (keep Archive) Execute(ctx context.Context, raw []byte, handlers map[string]Handler, call Call, permit func(string) bool) (any, error) {
	var req struct {
		Mode    string          `json:"mode"`
		Adapter string          `json:"adapter,omitempty"`
		ID      string          `json:"id,omitempty"`
		Receipt string          `json:"receipt_sha256,omitempty"`
		Input   json.RawMessage `json:"input,omitempty"`
		Proof   json.RawMessage `json:"proof,omitempty"`
		Seq     int             `json:"seq,omitempty"`
	}
	if jcs.Exact(raw, &req) != nil || call == nil || permit == nil {
		return nil, denied
	}
	if req.Mode == "reconcile" {
		if req.Adapter != "" || len(req.Input) > 0 || req.Seq < 1 || len(req.Proof) == 0 {
			return nil, denied
		}
		if keep != nil && keep(object{"reconciliation": req.Proof, "seq": req.Seq}) != nil {
			return nil, denied
		}
		var out json.RawMessage
		err := call("operation", object{"mode": "reconcile", "seq": req.Seq, "id": req.ID, "receipt_sha256": req.Receipt, "proof": req.Proof}, &out)
		return out, err
	}
	handler := handlers[req.Adapter]
	if req.ID != "" || req.Seq != 0 || req.Receipt != "" || handler == nil || len(req.Input) == 0 || (req.Mode != "prepare" && req.Mode != "reserve") || (req.Mode == "reserve") != (len(req.Proof) > 0) {
		return nil, denied
	}
	// Even a prepare may query a remote provider before it knows the plan.
	// During a shutdown only the two settlement verbs may reach an adapter.
	var preflight struct {
		Op string `json:"op"`
	}
	if !permit("") && (req.Adapter != "obligations" || !permit("8.7") ||
		json.Unmarshal(req.Input, &preflight) != nil ||
		(preflight.Op != "settlement" && preflight.Op != "settlement_close")) {
		return nil, denied
	}
	t := &ticket{call: call}
	ctx = context.WithValue(ctx, key{}, t)
	var used atomic.Bool
	out, err := handler(ctx, req.Input, func(p Plan, send func(string) (any, error)) (any, error) {
		if !used.CompareAndSwap(false, true) || !permit(p.Capability) || ctx.Err() != nil || p.Payload == nil || send == nil || p.Amount < 0 || p.Amount >= 1<<53 {
			return nil, denied
		}
		// Commit to the literal input bytes as well as the normalized request.
		// Large identifiers in a provider payload need not fit a JSON double.
		if p.Key == "" {
			if p.Amount != 0 {
				return nil, denied
			}
			// Exact read requests may use their typed arguments as an occurrence.
			// Never use the original byte representation as a deduplication key.
			k, err := jcs.Hash([]any{"office-request/v1", req.Adapter, p})
			if err != nil {
				return nil, denied
			}
			p.Key = k
		}
		h := sha256.Sum256(req.Input)
		private := object{"adapter": req.Adapter, "input_sha256": hex.EncodeToString(h[:]), "request": p.Payload}
		digest, err := jcs.Hash(private)
		if err != nil {
			return nil, err
		}
		p.Payload = digest
		args := object{"mode": req.Mode, "plan": p, "proof": req.Proof}
		if req.Mode == "prepare" {
			var proposal json.RawMessage
			err = call("operation", args, &proposal)
			return object{"proposal": proposal, "plan": p, "payload": private}, err
		}
		if keep != nil && keep(object{"request_bytes": raw, "plan": p, "payload": private, "proof": req.Proof}) != nil {
			return nil, denied
		}
		var grant struct {
			Permitted bool
			Expires   int64
			Review    json.RawMessage
			ID        string
			Seq       int
		}
		if err = call("operation", args, &grant); err != nil {
			return nil, err
		}
		if !grant.Permitted {
			return object{"state": "refused", "review": grant.Review}, nil
		}
		t.id, t.seq, t.expires = grant.ID, grant.Seq, grant.Expires
		t.current = func() bool { return permit(p.Capability) }
		t.active.Store(true)
		defer t.active.Store(false)
		var receipt any
		started := Check(ctx, grant.ID) == nil
		if started {
			receipt, err = send(grant.ID)
		}
		t.active.Store(false)
		if keep != nil && keep(object{"reservation": grant.Seq, "review": grant.Review, "receipt": receipt}) != nil {
			// Never certify evidence that cannot be reopened.
			receipt = nil
		}
		end := object{"mode": "finish", "id": grant.ID, "seq": grant.Seq}
		result := object{"state": "unknown", "id": grant.ID, "seq": grant.Seq, "review": grant.Review}
		if receipt == nil && !started {
			end["mode"], result["state"] = "withhold", "withheld"
		} else if err == nil && receipt != nil {
			if hash, e := jcs.Hash(receipt); e == nil {
				end["receipt_sha256"] = hash
				result["receipt"], result["state"] = receipt, "recorded"
			}
		}
		if call("operation", end, nil) != nil {
			result["state"] = "reconcile"
		}
		return result, nil
	})
	if !used.Load() {
		if req.Mode == "reserve" || !permit("") {
			return nil, denied
		}
		// Read-only responses still leave a sealed inspection record.
		if err == nil && keep != nil && keep(object{"request_bytes": raw, "observation": out}) != nil {
			return nil, denied
		}
	}
	return out, err
}
