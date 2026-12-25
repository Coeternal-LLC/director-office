// Package rules is how the office takes in rules written in the company's rules language, and asks them
// whether an act may go ahead.
//
// The office does not read the language. Outside it, a compiler turns a paper of sentences into a check file:
// for each tool a tree of questions about facts and amounts, each way ending in go or stop, with the sentences
// behind it (check.go). The Director puts a paper and its check file in force together, as it does the
// operating parameters; the latest such decision replaces the one before.
//
// Nothing here stops anything. The office asks the rules at each manager tool call that changes something and
// writes the answer in the call's log entry; the checks in code decide, as before (docs/office-rules.md).
package rules

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/Coeternal-LLC/director-office/internal/approval"
	"github.com/Coeternal-LLC/director-office/internal/entry"
)

// Kind is the proposal kind that sets the office's rules.
const Kind = "office_rules"

func init() {
	approval.RegisterKind(Kind,
		`Only a Director decision whose DECISION line is exactly "authorize" sets the office's rules; any other answer changes nothing.`,
		"The latest authorized set replaces the earlier one entirely.",
		"The rules are asked and their answers logged, but they stop nothing: the checks in code decide. No setting changes that; enforcing them is its own reviewed change of code.",
		"proposal.paper is the text of the rules and proposal.check is the check file made from it. The office refuses a proposal whose check file names another paper, asks for something the office cannot know, or gives one of the office's facts another meaning.",
		"The office cannot tell whether the check file says what the paper says. Anyone can make it again from the paper and compare. What will be followed is the check file, printed under office_context.proposal.reading.")
}

// Set is a paper of rules and the check file made from it.
type Set struct {
	Seq   int // the Director's decision that put it in force
	Paper string
	File  *File
}

// Read reads a proposal of this kind, and refuses one the office could not follow.
func Read(prop map[string]any) (*Set, error) {
	for k := range prop {
		if k != "kind" && k != "paper" && k != "check" {
			return nil, fmt.Errorf("unknown key %q: a rules proposal holds kind, paper and check", k)
		}
	}
	paper, _ := prop["paper"].(string)
	if strings.TrimSpace(paper) == "" {
		return nil, fmt.Errorf("paper: want the text of the rules")
	}
	check, ok := prop["check"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("check: want the check file, as an object")
	}
	raw, err := json.Marshal(check)
	if err != nil {
		return nil, err
	}
	f, err := Load(raw)
	if err != nil {
		return nil, fmt.Errorf("check: %w", err)
	}
	if sum := sha256.Sum256([]byte(paper)); f.Paper.SHA256 != hex.EncodeToString(sum[:]) {
		return nil, fmt.Errorf("the check file was not made from this paper: it names a paper with sha256 %q", f.Paper.SHA256)
	}
	lines := strings.Split(paper, "\n")
	for id, says := range f.Sentences {
		if !slices.ContainsFunc(lines, func(l string) bool {
			n, text, ok := strings.Cut(l, "|")
			return ok && strings.TrimSpace(n) == id && strings.TrimSpace(text) == says
		}) {
			return nil, fmt.Errorf("the check file has a sentence %s that the paper does not: %q", id, says)
		}
	}
	if len(f.Tools) == 0 {
		return nil, fmt.Errorf("check: it answers for no tool")
	}
	for name, says := range f.Facts {
		if Facts[name] == "" {
			return nil, fmt.Errorf("the rules ask for the fact %q, which this office cannot know", name)
		} else if Facts[name] != says {
			return nil, fmt.Errorf("the rules take the fact %q for %q; in this office it is %q", name, says, Facts[name])
		}
	}
	for name, a := range f.Amounts {
		if want, ok := Amounts[name]; !ok {
			return nil, fmt.Errorf("the rules ask for the amount %q, which this office cannot know", name)
		} else if want != (Amount{a.Says, a.Unit}) {
			return nil, fmt.Errorf("the rules take the amount %q for %q in %s; in this office it is %q in %s", name, a.Says, a.Unit, want.Says, want.Unit)
		}
	}
	return &Set{Paper: paper, File: f}, nil
}

// InForce is the set of the latest Director decision that authorized one. It is nil when there is none, and
// err says why the latest cannot be used; the office does not fall back to an older one.
func InForce(all []entry.Entry) (*Set, error) {
	for i := len(all) - 1; i >= 0; i-- {
		if e := all[i]; e["kind"] != "result" || e["role"] != "director" || e["operation"] != "decide" {
			continue
		}
		g, err := approval.Find(all, i, Kind)
		if err != nil {
			continue // not an authorized set of rules
		}
		s, err := Read(g.Proposal)
		if err != nil {
			return nil, fmt.Errorf("the rules set at seq %d cannot be used: %w", i, err)
		}
		s.Seq = i
		return s, nil
	}
	return nil, nil
}

// Partly lists the sentences that some tools are held to and others are not, with those others. A ban that
// misses an act it was meant for shows here, and nowhere else: the compiler is content once a ban binds one
// tool, whatever it leaves out.
func (s *Set) Partly() []any {
	held := map[string]map[string]bool{}
	for tool, t := range s.File.Tools {
		for _, n := range t.Tree {
			for _, id := range slices.Concat(n.Go, n.Stop) {
				if held[id] == nil {
					held[id] = map[string]bool{}
				}
				held[id][tool] = true
			}
		}
	}
	out := []any{}
	for _, id := range sorted(s.File.Sentences) {
		var in, not []string
		for _, tool := range sorted(s.File.Tools) {
			if held[id][tool] {
				in = append(in, tool)
			} else {
				not = append(not, tool)
			}
		}
		if len(in) > 0 && len(not) > 0 {
			out = append(out, map[string]any{"sentence": id, "says": s.File.Sentences[id], "held_to_it": in, "not_held_to_it": not})
		}
	}
	return out
}

// Print writes the check file out for a reader: for each tool every question in turn, and what comes of each
// answer. Ways that come together again are written out each time, so a very long print is cut short.
func (s *Set) Print() string {
	const most = 40000
	var b strings.Builder
	f := s.File
	for _, name := range sorted(f.Tools) {
		t := f.Tools[name]
		fmt.Fprintf(&b, "%s: %s\n", name, t.Says)
		var walk func(i int, lead, pad string)
		walk = func(i int, lead, pad string) {
			n := t.Tree[i]
			switch {
			case b.Len() > most:
				return
			case n.Go != nil:
				fmt.Fprintf(&b, "%sGO (%s)\n", lead, strings.Join(n.Go, ", "))
				return
			case n.Stop != nil:
				fmt.Fprintf(&b, "%sSTOP (%s)\n", lead, strings.Join(n.Stop, ", "))
				return
			case n.Least != nil:
				fmt.Fprintf(&b, "%s%s is at least %d %s?\n", lead, n.Ask, *n.Least, f.Amounts[n.Ask].Unit)
			case n.Over != "" && n.Parts[0] == n.Parts[1]:
				fmt.Fprintf(&b, "%s%s is more than %s?\n", lead, n.Ask, n.Over)
			case n.Over != "":
				fmt.Fprintf(&b, "%s%s × %d is more than %s × %d?\n", lead, n.Ask, n.Parts[0], n.Over, n.Parts[1])
			default:
				fmt.Fprintf(&b, "%s%s\n", lead, f.Facts[n.Ask])
			}
			walk(n.Yes, pad+"yes: ", pad+"  ")
			walk(n.No, pad+"no: ", pad+"  ")
		}
		walk(0, "  ", "  ")
	}
	if b.Len() > most {
		b.WriteString("... cut short: too long to print whole\n")
	}
	return b.String()
}

func sorted[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { // 2 before 10
		if len(out[i]) != len(out[j]) && digits(out[i]) && digits(out[j]) {
			return len(out[i]) < len(out[j])
		}
		return out[i] < out[j]
	})
	return out
}

func digits(s string) bool { return strings.Trim(s, "0123456789") == "" }
