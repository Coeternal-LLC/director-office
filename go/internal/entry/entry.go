// Package entry defines company log v1: one entry per thing the company itself does or attests to.
//
// It shares its shape with the operator log (coeternal.operator.entry/v1) where the meaning is
// the same. Differences: `role` (which part of the company acted) replaces operator/agent;
// entries are signed by keys held inside the TEE, so no person can sign one; an action is logged
// twice, an `intent` written before it starts and a `result` written after, so a crash mid-action
// still leaves a trace; model calls carry the full request, response and the provider's signed
// receipt in `model_call`. There is no `basis` or `time_quality`: every entry is observed by the
// service at the time. Each entry carries one signature per algorithm, so the log stays
// verifiable if one algorithm falls; log heads are also anchored by hash outside the log.
//
// Entries are plain JSON values (map[string]any). entry_sha256 is sha256 over the RFC 8785
// canonical form of every field except entry_sha256 and signatures.
package entry

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
)

const Schema = "coeternal.company.entry/v1"

// Anchors (see go/internal/office/anchor.go): an intent with this action holds the anchor record in
// `input` and its hash in `reference`; the transaction's data is AnchorPrefix followed by that hash.
const (
	AnchorAction = "anchor log heads"
	AnchorPrefix = "coeternal-anchor/v1:"
)

type Entry = map[string]any

var (
	Fields = []string{"schema", "seq", "prev_entry_sha256", "time", "recorded_at", "kind", "operation", "action",
		"role", "system", "via", "amount", "outcome", "refers_to", "reference", "input", "output", "model_call",
		"evidence", "service", "entry_sha256", "signatures"}
	unhashed = map[string]bool{"entry_sha256": true, "signatures": true}
	Vocab    = map[string][]string{
		"kind": {"intent", "result", "attestation"},
		"operation": {"create", "update", "delete", "publish", "configure", "transfer", "pay", "share", "sign",
			"approve", "authenticate", "deploy", "build", "run", "read", "cancel", "decide", "attest"},
		"role":    {"director", "manager", "auditor", "service"},
		"outcome": {"success", "failure", "pending", "unknown", "other"},
	}
	Relations = map[string]string{"corrects": "corrected", "abandons": "abandoned", "supersedes": "superseded",
		"completes": "completed", "reverts": "reverted", "follows": "followed"}
)

// Now is the entry timestamp format: UTC, milliseconds, explicit offset.
func Now() string { return FormatTime(time.Now()) }

func FormatTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000") + "+00:00" }

// BodyHash is sha256 over the canonical form of every field except entry_sha256 and signatures.
func BodyHash(e Entry) (string, error) {
	body := make(map[string]any, len(e))
	for k, v := range e {
		if !unhashed[k] {
			body[k] = v
		}
	}
	return jcs.Hash(body)
}

// Seal sets entry_sha256 and signatures. signer may be nil (outside a TEE): signatures is then empty.
func Seal(e Entry, signer *signing.Signer) error {
	h, err := BodyHash(e)
	if err != nil {
		return err
	}
	e["entry_sha256"] = h
	sigs := []any{}
	if signer != nil {
		ss, err := signer.Sign(h)
		if err != nil {
			return err
		}
		for _, s := range ss {
			sigs = append(sigs, map[string]any{"alg": s.Alg, "public_key": s.PublicKey, "sig": s.Sig})
		}
	}
	e["signatures"] = sigs
	return nil
}

// Int reads a JSON number that must be a whole number.
func Int(v any) (int, bool) {
	f, ok := v.(float64)
	if !ok || f != math.Trunc(f) || f < 0 || f > 1<<53 {
		return 0, false
	}
	return int(f), true
}

func Str(v any) string { s, _ := v.(string); return s }

func contains(list []string, s any) bool {
	str, ok := s.(string)
	if !ok {
		return false
	}
	for _, x := range list {
		if x == str {
			return true
		}
	}
	return false
}

// CheckFields reports schema problems in one entry.
func CheckFields(e Entry) []string {
	seqv := e["seq"]
	seq, seqOK := Int(seqv)
	label := fmt.Sprintf("seq %v", jsonish(seqv))
	if e["schema"] != Schema {
		return []string{fmt.Sprintf("%s: schema is not %s", label, Schema)}
	}
	var p []string
	if !seqOK {
		p = append(p, label+": seq is not a whole number")
	}
	var missing, extra []string
	known := map[string]bool{}
	for _, f := range Fields {
		known[f] = true
		if _, ok := e[f]; !ok {
			missing = append(missing, f)
		}
	}
	for f := range e {
		if !known[f] {
			extra = append(extra, f)
		}
	}
	sort.Strings(extra)
	if len(missing) > 0 || len(extra) > 0 {
		p = append(p, fmt.Sprintf("%s: missing %v extra %v", label, missing, extra))
	}
	for _, f := range []string{"kind", "operation", "role", "outcome"} {
		if !contains(Vocab[f], e[f]) {
			p = append(p, fmt.Sprintf("%s: %s=%s not in %v", label, f, jsonish(e[f]), Vocab[f]))
		}
	}
	r := e["refers_to"]
	if r != nil {
		m, ok := r.(map[string]any)
		rs, rsOK := Int(m["seq"])
		if !ok || Relations[Str(m["relation"])] == "" || !rsOK || !seqOK || rs >= seq {
			p = append(p, fmt.Sprintf("%s: bad refers_to %s", label, jsonish(r)))
		}
	}
	if e["kind"] == "result" && r == nil {
		p = append(p, label+": result without refers_to")
	}
	return p
}

func jsonish(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}

// AttestedKeys returns the keys the log's own attestation entries name, as "alg public_key".
func AttestedKeys(entries []Entry) map[string]bool {
	keys := map[string]bool{}
	for _, e := range entries {
		if e["kind"] != "attestation" {
			continue
		}
		ev, _ := e["evidence"].(map[string]any)
		list, _ := ev["signing_keys"].([]any)
		for _, k := range list {
			km, _ := k.(map[string]any)
			keys[Str(km["alg"])+" "+Str(km["public_key"])] = true
		}
	}
	return keys
}

// VerifyChain returns problems; empty means intact. With checkSignatures, every entry must carry
// a valid signature for each algorithm in signing.Algs, by a key the current service attestation names.
func VerifyChain(entries []Entry, checkSignatures bool) []string {
	var problems []string
	var prev any
	var keys map[string]bool

	for i, e := range entries {
		label := fmt.Sprintf("seq %v", jsonish(e["seq"]))
		problems = append(problems, CheckFields(e)...)
		h, err := BodyHash(e)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: cannot hash: %v", label, err))
		} else if h != e["entry_sha256"] {
			problems = append(problems, label+": hash mismatch")
		}
		if seq, ok := Int(e["seq"]); !ok || seq != i || e["prev_entry_sha256"] != prev {
			problems = append(problems, label+": broken chain")
		}
		if mc, ok := e["model_call"].(map[string]any); ok && mc["request_body"] != nil {
			if rh, err := jcs.Hash(mc["request_body"]); err != nil || rh != mc["request_sha256"] {
				problems = append(problems, label+": model request hash mismatch")
			}
		}
		if e["kind"] == "intent" && e["input"] != nil {
			if ih, err := jcs.Hash(e["input"]); err != nil || ih != e["reference"] {
				problems = append(problems, label+": intent reference is not the hash of its input")
			}
		}
		if e["kind"] == "result" && e["action"] == AnchorAction && e["outcome"] != "failure" {
			r, _ := e["refers_to"].(map[string]any)
			out, _ := e["output"].(map[string]any)
			if t, ok := Int(r["seq"]); !ok || t >= i ||
				Str(out["data"]) != "0x"+hex.EncodeToString([]byte(AnchorPrefix))+Str(entries[t]["reference"]) {
				problems = append(problems, label+": anchor transaction data does not carry its intent's record hash")
			}
		}
		if ev, ok := e["evidence"].(map[string]any); ok && ev["quote_report_data"] != nil {
			var bound any = ev["signing_keys"]
			if ev["accounts"] != nil {
				bound = map[string]any{"accounts": ev["accounts"], "signing_keys": ev["signing_keys"]}
			}
			if bh, err := jcs.Hash(bound); err != nil || bh != ev["quote_report_data"] {
				problems = append(problems, label+": quote report data does not bind the signing keys and accounts")
			}
		}
		if checkSignatures {
			if ev, _ := e["evidence"].(map[string]any); e["kind"] == "attestation" && e["role"] == "service" && e["outcome"] == "success" && ev["signing_keys"] != nil {
				keys = AttestedKeys(entries[i : i+1])
			}
			good := map[string]bool{}
			sigs, _ := e["signatures"].([]any)
			for _, s := range sigs {
				sm, _ := s.(map[string]any)
				sig := signing.Signature{Alg: Str(sm["alg"]), PublicKey: Str(sm["public_key"]), Sig: Str(sm["sig"])}
				switch {
				case !keys[sig.Alg+" "+sig.PublicKey]:
					problems = append(problems, fmt.Sprintf("%s: %s key not attested", label, sig.Alg))
				case signing.Verify(sig, Str(e["entry_sha256"])) != nil:
					problems = append(problems, fmt.Sprintf("%s: %s signature invalid", label, sig.Alg))
				default:
					good[sig.Alg] = true
				}
			}
			for _, alg := range signing.Algs {
				if !good[alg] {
					problems = append(problems, fmt.Sprintf("%s: no valid %s signature", label, alg))
				}
			}
		}
		prev = e["entry_sha256"]
	}
	return problems
}

// Status gives the current state of each entry. An intent with no later result is `open`
// (in flight, or interrupted by a crash).
func Status(entries []Entry) []string {
	state := make([]string, len(entries))
	for i, e := range entries {
		state[i] = "final"
		if e["kind"] == "intent" {
			state[i] = "open"
		}
	}
	for _, e := range entries {
		r, ok := e["refers_to"].(map[string]any)
		if !ok {
			continue
		}
		if t, ok := Int(r["seq"]); ok && t < len(state) {
			seq, _ := Int(e["seq"])
			state[t] = fmt.Sprintf("%s by %d", Relations[Str(r["relation"])], seq)
		}
	}
	return state
}

// Summary is a one-line description of an entry, for listings.
func Summary(e Entry, state string) string {
	seq, _ := Int(e["seq"])
	rec := Str(e["recorded_at"])
	if len(rec) > 19 {
		rec = rec[:19]
	}
	return strings.TrimRight(fmt.Sprintf("%5d %-19s %-11s %-8s %-16s %s", seq, rec, Str(e["kind"]),
		Str(e["outcome"]), state, Str(e["action"])), " ")
}
