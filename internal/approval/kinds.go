package approval

import (
	"sort"
	"sync"
)

// What code enforces for each kind of proposal, stated next to the code that enforces it. The
// office attaches these to every Director request about a proposal of that kind, so the asker
// cannot misstate them.

var (
	kindsMu sync.Mutex
	kinds   = map[string][]string{}
)

// RegisterKind records the rules code enforces for a proposal kind. Packages call it from init.
func RegisterKind(kind string, rules ...string) {
	kindsMu.Lock()
	defer kindsMu.Unlock()
	kinds[kind] = append(kinds[kind], rules...)
}

// KindRules returns the rules code enforces for a proposal kind; nil if none are registered.
func KindRules(kind string) []string {
	kindsMu.Lock()
	defer kindsMu.Unlock()
	return append([]string(nil), kinds[kind]...)
}

// Kinds lists the registered proposal kinds.
func Kinds() []string {
	kindsMu.Lock()
	defer kindsMu.Unlock()
	var out []string
	for k := range kinds {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func init() {
	RegisterKind(ParametersKind,
		`Only a Director decision whose DECISION line is exactly "authorize" sets the operating parameters; any other answer changes nothing.`,
		"The latest authorized set replaces the earlier one entirely. A tool not listed in proposal.tools cannot be used by the manager: the office does not offer it and refuses any call to it.",
		"With no set in force, or a malformed latest set, the manager can use no tool at all.",
		"Each tool's entry in proposal.tools is passed to that tool as its limits. What each tool does with each key is stated in the tool's own limits documentation, which the office attaches; a tool refuses a call when a limit it requires is missing.",
		"Parameters only narrow what code allows: no limit can widen a check in code.",
		"proposal.audit, if present, chooses the auditor model (model) and limits requested audits (max_requested_per_day, max_requested_cost_usd_per_day, max_focus_chars). With no audit model in force, audits record the office's checks only; with no limit set, requested audits are unlimited. Routine audits are never refused.",
		"proposal.manager, if present, chooses the manager model (model) and the most model calls one task may make (max_steps, default 12). With no manager model in force, the manager cannot run. A new manager model is a new manager, with its own standing.",
		"proposal.audit may also set open_intent_minutes, how long an intent may wait before the audit lists it (default 60).",
		"An unknown audit or manager key, or a value of the wrong type, makes the whole set malformed, so the manager can use no tool.")
}
