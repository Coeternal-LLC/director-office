package record

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
)

// keySpan is one key's validity for an operator: from its registry entry's recorded_at until
// revoked (zero until means still valid).
type keySpan struct {
	key         signing.Key
	from, until time.Time
}

type registry struct {
	keys     map[string][]*keySpan // operator name -> keys, in the order added
	verified map[string]bool       // entry_sha256 of registry entries already checked here
}

func recordedAt(e entry.Entry) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, entry.Str(e["recorded_at"]))
	return t
}

// active lists an operator's keys valid at t.
func (r *registry) active(name string, t time.Time) []signing.Key {
	var out []signing.Key
	for _, s := range r.keys[name] {
		if !t.Before(s.from) && (s.until.IsZero() || t.Before(s.until)) {
			out = append(out, s.key)
		}
	}
	return out
}

// RegistryChange is an entry's registry change, if it makes one.
func RegistryChange(e entry.Entry) (change, operator string, keys []signing.Key, ok bool) {
	if e["schema"] != OperatorSchema || e["system"] != RegistrySystem {
		return "", "", nil, false
	}
	ev, _ := e["evidence"].(map[string]any)
	rc, _ := ev["registry"].(map[string]any)
	if rc == nil {
		return "", "", nil, false
	}
	list, _ := rc["keys"].([]any)
	for _, k := range list {
		km, _ := k.(map[string]any)
		keys = append(keys, signing.Key{Alg: entry.Str(km["alg"]), PublicKey: entry.Str(km["public_key"])})
	}
	return entry.Str(rc["change"]), entry.Str(rc["operator"]), keys, true
}

// checkSigs requires, for every algorithm among keys, a valid signature by one of keys, and no
// signature by any other key.
func checkSigs(l string, e entry.Entry, keys []signing.Key) []string {
	if len(keys) == 0 {
		return []string{l + ": operator has no registered key at recorded_at"}
	}
	allowed := map[string]bool{}
	need := map[string]bool{}
	for _, k := range keys {
		allowed[k.Alg+" "+k.PublicKey] = true
		need[k.Alg] = true
	}
	var p []string
	good := map[string]bool{}
	for _, s := range Sigs(e) {
		switch {
		case !allowed[s.Alg+" "+s.PublicKey]:
			p = append(p, fmt.Sprintf("%s: %s key not registered for this operator at recorded_at", l, s.Alg))
		case signing.VerifyNS(s, signing.OperatorNamespace, entry.Str(e["entry_sha256"])) != nil:
			p = append(p, fmt.Sprintf("%s: %s signature invalid", l, s.Alg))
		default:
			good[s.Alg] = true
		}
	}
	algs := make([]string, 0, len(need))
	for a := range need {
		algs = append(algs, a)
	}
	sort.Strings(algs)
	for _, a := range algs {
		if !good[a] {
			p = append(p, fmt.Sprintf("%s: no valid %s signature", l, a))
		}
	}
	return p
}

// buildRegistry replays registry entries in recorded_at order. With signatures, a change counts
// only when validly signed: the first by the keys it adds, later ones by an operator already active.
func buildRegistry(es []entry.Entry, signatures bool) (*registry, []string) {
	r := &registry{keys: map[string][]*keySpan{}, verified: map[string]bool{}}
	var changes []entry.Entry
	for _, e := range es {
		if _, _, _, ok := RegistryChange(e); ok {
			changes = append(changes, e)
		}
	}
	sort.SliceStable(changes, func(i, j int) bool { return recordedAt(changes[i]).Before(recordedAt(changes[j])) })
	var p []string
	for i, e := range changes {
		change, name, keys, _ := RegistryChange(e)
		w := Writer(e)
		l := label(w, e)
		at := recordedAt(e)
		if at.IsZero() || i > 0 && !recordedAt(changes[i-1]).Before(at) {
			p = append(p, l+": invalid or ambiguous registry time")
			continue
		}
		if h, err := entry.BodyHash(e); signatures && (err != nil || e["entry_sha256"] != h) {
			p = append(p, l+": registry hash mismatch")
			continue
		}
		if !nameRE.MatchString(name) {
			p = append(p, fmt.Sprintf("%s: registry operator %q is not a valid name", l, name))
			continue
		}
		if signatures {
			var signer []signing.Key
			if i == 0 {
				if change != "add" || w != OperatorPrefix+name {
					p = append(p, l+": the first registry entry must be an operator adding their own keys")
					continue
				}
				signer = keys
			} else {
				signer = r.active(strings.TrimPrefix(w, OperatorPrefix), at)
			}
			if sp := checkSigs(l, e, signer); len(sp) > 0 {
				p = append(p, sp...)
				p = append(p, l+": registry change not applied")
				continue
			}
			r.verified[entry.Str(e["entry_sha256"])] = true
		}
		switch change {
		case "add":
			for _, k := range keys {
				r.keys[name] = append(r.keys[name], &keySpan{key: k, from: at})
			}
		case "rotate":
			for _, s := range r.keys[name] {
				if s.until.IsZero() {
					s.until = at
				}
			}
			for _, k := range keys {
				r.keys[name] = append(r.keys[name], &keySpan{key: k, from: at})
			}
		case "revoke":
			for _, s := range r.keys[name] {
				if !s.until.IsZero() {
					continue
				}
				for _, k := range keys {
					if k == s.key {
						s.until = at
					}
				}
				if len(keys) == 0 {
					s.until = at
				}
			}
		default:
			p = append(p, fmt.Sprintf("%s: registry change %q is not add, rotate or revoke", l, change))
		}
		for _, k := range keys {
			if k.Alg != signing.Ed25519 && k.Alg != signing.SLHDSA {
				p = append(p, fmt.Sprintf("%s: unsupported key algorithm %q", l, k.Alg))
			}
		}
	}
	return r, p
}

// check verifies a signed operator entry against the registry at its recorded_at.
func (r *registry) check(w string, e entry.Entry) []string {
	if r.verified[entry.Str(e["entry_sha256"])] {
		return nil
	}
	if _, _, _, ok := RegistryChange(e); ok {
		return nil // reported by buildRegistry
	}
	return checkSigs(label(w, e), e, r.active(strings.TrimPrefix(w, OperatorPrefix), recordedAt(e)))
}

// ActiveKeys lists an operator's registered keys valid at t, from a record whose registry
// entries check out with their signatures.
func ActiveKeys(es []entry.Entry, operator string, t time.Time) ([]signing.Key, []string) {
	r, problems := buildRegistry(es, true)
	return r.active(operator, t), problems
}

// SignedByOperator reports whether an operator entry carries valid signatures from keys
// registered to its operator at its recorded_at, and none from any other key.
func SignedByOperator(es []entry.Entry, e entry.Entry) bool {
	if e["schema"] != OperatorSchema || len(Sigs(e)) == 0 {
		return false
	}
	r, problems := buildRegistry(es, true)
	h, err := entry.BodyHash(e)
	if len(problems) > 0 || err != nil || e["entry_sha256"] != h || recordedAt(e).IsZero() {
		return false
	}
	return len(checkSigs("", e, r.active(entry.Str(e["operator"]), recordedAt(e)))) == 0
}

// MatchesRoot compares the first registry act with an independently
// obtained digest. Callers must still verify signatures and continuity.
func MatchesRoot(es []entry.Entry, pin string) bool {
	var first entry.Entry
	for _, e := range es {
		if _, _, _, ok := RegistryChange(e); !ok {
			continue
		}
		if first == nil || recordedAt(e).Before(recordedAt(first)) {
			first = e
		}
	}
	return len(pin) == 64 && first != nil && first["entry_sha256"] == pin
}
