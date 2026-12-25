// Package tools is how the manager gets its tools. Each feature is a toolset in its own package
// under internal/toolsets: it registers itself in init(), reads its own settings from the
// environment, and stays off unless they are set. The office logs every call the same way
// whichever toolset it belongs to, so adding a toolset never touches the manager loop, the
// config package or the other toolsets.
//
// To add one: create internal/toolsets/<name>, call tools.Register in its init(), and add a
// one-line file cmd/director-office/toolset_<name>.go that imports it. See docs/FEATURES.md.
package tools

import (
	"fmt"
	"github.com/Coeternal-LLC/director-office/internal/private"

	"github.com/Coeternal-LLC/director-office/internal/entry"
	"sort"
	"sync"
)

// Spec is one function the manager can call.
type Spec struct {
	Name        string
	Description string
	Params      map[string]any // JSON Schema properties
	Required    []string
	// Operation is the log entry's operation: "read" for calls that change nothing, otherwise a
	// verb from the log's vocabulary (entry.Vocab), such as "transfer" or "publish". Build
	// refuses any other.
	Operation string
	// Limits documents the keys this tool reads from its entry in the operating parameters: key ->
	// what the code does with it. It travels with the tool, so whoever sets the parameters (the
	// Director) reads what the code enforces, not someone's account of it.
	Limits map[string]string
}

// Call is one tool call as the model made it.
type Call struct {
	Name string
	Args map[string]any
	// IdempotencyKey is the hash of the call's intent entry. A toolset that changes anything passes
	// it to the outside service, so a retried call cannot happen twice.
	IdempotencyKey string
	// Limits are this tool's limits from the operating parameters in force, as the
	// Director set them; the office passes them only for a tool the parameters permit.
	Limits map[string]any
}

// Result is what a tool returns. Private values are withheld from both model and log.
type Result struct {
	Output any
	Amount string // optional money moved, for the entry's amount field, like "50.00 USD (sandbox)"
}

// Toolset is one feature's tools.
type Toolset interface {
	Name() string   // short id: "printify", "limits"
	System() string // what it talks to, for the log: "Printify"
	Host() string   // the host it talks to, for the log's via field
	// Notes is added to the manager's brief under the toolset's name: rules for using these tools.
	Notes() string
	Specs() []Spec
	Run(Call) (Result, error)
}

// LogReader is read access to the company log.
type LogReader interface{ All() []entry.Entry }

// UsesLog is implemented by a toolset that must read the company log, for example to check a
// Director decision before acting on it. The office calls UseLog once, before the first call.
type UsesLog interface{ UseLog(LogReader) }

// KeyFunc derives a key inside the TEE for a domain and algorithm (dstack GetKey): the same key on
// every boot of the same app, and never outside it.
type KeyFunc func(domain, algorithm string) ([]byte, error)

// UsesKeys is implemented by a toolset that holds a key of its own, such as a wallet it signs in
// with. The office calls UseKeys once, before the first call; a toolset whose UseKeys fails, or
// that runs where there is no TEE, is turned off.
type UsesKeys interface{ UseKeys(KeyFunc) error }

// HasAccounts is implemented by a toolset that holds accounts, so the startup attestation can
// name them (address, purpose, key domain).
type HasAccounts interface{ Accounts() []map[string]any }

// Known is what the office can vouch for about one tool call, under the names in internal/rules: facts that
// are so or not so, and amounts. What cannot be known is left out, never guessed.
type Known struct {
	Facts   map[string]bool
	Amounts map[string]int64
}

// KnowsFacts is implemented by a toolset whose tools the office's rules ask about (internal/rules). Facts
// answers from the log, the operating parameters and the call's terms, before the call runs. It changes
// nothing and calls no outside service.
type KnowsFacts interface{ Facts(Call) Known }

// Private marks a value for the encrypted record only, such as a customer address.
type Private struct{ Value any }

// Env reads a setting. Production passes os.Getenv; tests pass a map lookup.
type Env func(string) string

// Factory builds a toolset from settings. It returns (nil, reason) when the toolset is off,
// usually because its keys are not set, and an error only for settings that are present but wrong.
type Factory func(Env) (ts Toolset, off string, err error)

var (
	mu       sync.Mutex
	registry = map[string]Factory{}
)

// Register adds a toolset. Call it from the toolset package's init().
func Register(name string, f Factory) {
	mu.Lock()
	defer mu.Unlock()
	if _, dup := registry[name]; dup {
		panic("tools: toolset " + name + " registered twice")
	}
	registry[name] = f
}

// Build makes every registered toolset that is on, in name order, and says why the others are off.
func Build(env Env) (on []Toolset, off map[string]string, err error) {
	mu.Lock()
	names := make([]string, 0, len(registry))
	for n := range registry {
		names = append(names, n)
	}
	mu.Unlock()
	sort.Strings(names)
	off = map[string]string{}
	seen := map[string]string{}
	for _, n := range names {
		ts, why, err := registry[n](env)
		if err != nil {
			return nil, nil, fmt.Errorf("toolset %s: %w", n, err)
		}
		if ts == nil {
			off[n] = why
			continue
		}
		for _, s := range ts.Specs() {
			if !validOperation(s.Operation) {
				return nil, nil, fmt.Errorf("tool %q in %s: operation %q is not in the log's vocabulary %v",
					s.Name, n, s.Operation, entry.Vocab["operation"])
			}
			if other, dup := seen[s.Name]; dup {
				return nil, nil, fmt.Errorf("tool %q is in both %s and %s", s.Name, other, n)
			}
			seen[s.Name] = n
		}
		on = append(on, ts)
	}
	return on, off, nil
}

// validOperation reports whether op is a verb the company log accepts; the office refuses to
// write any other, so a toolset using one would fail at its first call instead of at startup.
func validOperation(op string) bool {
	for _, v := range entry.Vocab["operation"] {
		if v == op {
			return true
		}
	}
	return false
}

// Schema is a spec in the OpenAI tools format.
func (s Spec) Schema() map[string]any {
	req := s.Required
	if req == nil {
		req = []string{}
	}
	props := s.Params
	if props == nil {
		props = map[string]any{}
	}
	return map[string]any{"type": "function", "function": map[string]any{"name": s.Name, "description": s.Description,
		"parameters": map[string]any{"type": "object", "properties": props, "required": req, "additionalProperties": false}}}
}

// Withhold returns v with every Private value replaced by a marker, for the log, and v with every
// Private unwrapped, for private use only. Each marker carries a salted commitment to its value; the
// openings that prove what was withheld are dropped here. Use WithholdOpen to keep them for the
// entry's private file.
func Withhold(v any) (public, full any) {
	p, f, _ := WithholdOpen(v)
	return p, f
}

// WithholdOpen is Withhold that also returns the openings of its markers (private.Commit).
func WithholdOpen(v any) (public, full any, openings []map[string]any) {
	var walk func(any) (any, any)
	walk = func(v any) (any, any) {
		switch x := v.(type) {
		case Private:
			_, f := walk(x.Value)
			marker, op, err := private.Commit(f)
			if err != nil { // no randomness: withhold without a commitment rather than leak
				return map[string]any{"withheld": private.Withheld}, f
			}
			openings = append(openings, op)
			return marker, f
		case *Private:
			if x == nil {
				return nil, nil
			}
			return walk(*x)
		case map[string]any:
			p, f := make(map[string]any, len(x)), make(map[string]any, len(x))
			for k, e := range x {
				p[k], f[k] = walk(e)
			}
			return p, f
		case []any:
			p, f := make([]any, len(x)), make([]any, len(x))
			for i, e := range x {
				p[i], f[i] = walk(e)
			}
			return p, f
		case []map[string]any:
			p, f := make([]any, len(x)), make([]any, len(x))
			for i, e := range x {
				p[i], f[i] = walk(e)
			}
			return p, f
		}
		return v, v
	}
	public, full = walk(v)
	return public, full, openings
}

// Helpers for reading arguments.

func Str(args map[string]any, k string) string { s, _ := args[k].(string); return s }

// Int reads a whole number argument; ok is false when it is missing or not whole.
func Int(args map[string]any, k string) (int64, bool) {
	f, ok := args[k].(float64)
	if !ok || f != float64(int64(f)) {
		return 0, false
	}
	return int64(f), true
}

// String and Integer are JSON Schema properties.
func String(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
func Integer(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}
