// The check file: the rules worked out beforehand, as questions and answers. Everything the rules mean was
// decided when the file was made, by the compiler of the rules language, outside the office; this only walks
// the finished tree. It is a copy of the reader that comes with the compiler (office/go/check.go), which tests
// it against a second one. Change it there first.
package rules

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"slices"
	"strings"
)

type File struct {
	Format string `json:"format"`
	Paper  struct {
		Title   string `json:"title"`
		Company string `json:"company"`
		SHA256  string `json:"sha256"` // of the paper this was made from: compare it with the paper you hold
	} `json:"paper"`
	Sentences map[string]string `json:"sentences"`
	Facts     map[string]string `json:"facts"`
	Amounts   map[string]struct {
		Says string `json:"says"`
		Unit string `json:"unit"`
	} `json:"amounts"`
	Always     []string          `json:"always"`
	Notes      []string          `json:"notes"`
	Duties     []string          `json:"duties"`
	NotChecked map[string]string `json:"not_checked"`
	Tools      map[string]struct {
		Says string `json:"says"`
		Tree []Node `json:"tree"`
	} `json:"tools"`
}

// Node is a question or a way out. Every branch leads further down the list.
type Node struct {
	Ask   string   `json:"ask,omitempty"`
	Least *int64   `json:"least,omitempty"` // an amount: is it at least this much?
	Over  string   `json:"over,omitempty"`  // or: is it more than another amount
	Parts []int64  `json:"parts,omitempty"` // which part of the one, and of the other, in hundredths of a percent
	Yes   int      `json:"yes,omitempty"`
	No    int      `json:"no,omitempty"`
	Go    []string `json:"go,omitempty"`   // the sentences that allow it
	Stop  []string `json:"stop,omitempty"` // the sentences that stand in the way
}

// Format names the kind of check file this office reads. The language is still to be named: when its compiler
// writes another name here, this is the one line to change.
const Format = "ll2-check/1"

// Many: no amount is larger, so that nothing runs over
const Many = 100_000_000_000_000

type Answer int

const (
	Stop Answer = iota // the answer when anything is wrong
	Hold               // something has to be known first
	Go
)

func (a Answer) String() string { return [...]string{"stop", "hold", "go"}[a] }

type Verdict struct {
	Answer Answer
	// Go: the sentences that allow it. Stop: those that stand in the way. Hold: the facts and amounts to find out
	Because []string
}

// Load reads a check file and refuses one that is not whole.
func Load(data []byte) (*File, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	f := new(File)
	if err := d.Decode(f); err != nil {
		return nil, err
	}
	if f.Format != Format {
		return nil, fmt.Errorf("not a check file of this kind: %q", f.Format)
	}
	for name, t := range f.Tools {
		if len(t.Tree) == 0 {
			return nil, fmt.Errorf("%s: an empty tree", name)
		}
		for i, n := range t.Tree {
			_, fact := f.Facts[n.Ask]
			_, amount := f.Amounts[n.Ask]
			other, two := f.Amounts[n.Over]
			if n.Over != "" || n.Parts != nil {
				fact, amount, two = false, false, amount && two && n.Least == nil && other.Unit == f.Amounts[n.Ask].Unit && len(n.Parts) == 2 && min(n.Parts[0], n.Parts[1]) > 0 && max(n.Parts[0], n.Parts[1]) <= Many
			}
			branch := n.Yes > i && n.No > i && n.Yes < len(t.Tree) && n.No < len(t.Tree) && n.Go == nil && n.Stop == nil
			leaf := (n.Go == nil) != (n.Stop == nil) && n.Ask == "" && n.Least == nil && n.Yes == 0 && n.No == 0 && n.Over == "" && n.Parts == nil
			if !leaf && !(branch && (n.Least == nil && fact || n.Least != nil && amount || two)) {
				return nil, fmt.Errorf("%s: line %d of the tree makes no sense", name, i)
			}
		}
	}
	return f, nil
}

// Check says whether the tool may go ahead. Leave out what is not known: the answer is then Hold, unless it makes no difference.
func (f *File) Check(tool string, facts map[string]bool, amounts map[string]int64) (Verdict, error) {
	t, ok := f.Tools[tool]
	if !ok {
		return Verdict{}, fmt.Errorf("the rules know no tool called %s", tool)
	}
	var odd []string
	for k := range facts {
		if _, ok := f.Facts[k]; !ok {
			odd = append(odd, k)
		}
	}
	for k, v := range amounts {
		if _, ok := f.Amounts[k]; !ok || v < 0 || v > Many {
			odd = append(odd, k)
		}
	}
	if odd != nil {
		slices.Sort(odd)
		return Verdict{}, fmt.Errorf("the rules ask nothing called %s, or an amount is less than nothing", strings.Join(odd, ", "))
	}
	done := make([]Verdict, len(t.Tree))
	for i := len(t.Tree) - 1; i >= 0; i-- {
		n := t.Tree[i]
		if n.Ask == "" {
			done[i] = Verdict{Stop, n.Stop}
			if n.Go != nil {
				done[i] = Verdict{Go, n.Go}
			}
			continue
		}
		yes, no := done[n.Yes], done[n.No]
		is, known := facts[n.Ask]
		if n.Least != nil {
			var v int64
			v, known = amounts[n.Ask]
			is = v >= *n.Least
		}
		missing := []string{n.Ask}
		if n.Over != "" {
			a, one := amounts[n.Ask]
			b, two := amounts[n.Over]
			known = one && two
			is = new(big.Int).Mul(big.NewInt(a), big.NewInt(n.Parts[0])).Cmp(new(big.Int).Mul(big.NewInt(b), big.NewInt(n.Parts[1]))) > 0
			if one {
				missing = nil
			}
			if !two {
				missing = append(missing, n.Over)
			}
		}
		switch {
		case known && is:
			done[i] = yes
		case known:
			done[i] = no
		case yes.Answer == no.Answer && yes.Answer != Hold:
			done[i] = Verdict{yes.Answer, union(yes.Because, no.Because)}
		default:
			ask := missing
			for _, v := range []Verdict{yes, no} {
				if v.Answer == Hold {
					ask = union(ask, v.Because)
				}
			}
			done[i] = Verdict{Hold, ask}
		}
	}
	return done[0], nil
}

func union(a, b []string) []string {
	o := slices.Concat(a, b)
	slices.Sort(o)
	return slices.Compact(o)
}
