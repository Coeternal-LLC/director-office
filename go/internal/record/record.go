// Package record reads and checks the company record: company entries and operator entries in
// one repo, told apart by signature, each writer with its own hash chain. See docs/record.md.
package record

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
)

const (
	Schema         = "coeternal.record/v1"
	OperatorSchema = "coeternal.operator.entry/v2"
	Company        = "company"
	OperatorPrefix = "operator/"
	RegistrySystem = "operator registry"

	TypeCompanyAct     = "company act"
	TypeOperatorAct    = "operator act"
	TypeOperatorReport = "operator report"
)

var (
	OperatorFields = []string{"schema", "writer", "seq", "prev_entry_sha256", "type", "time", "time_quality",
		"recorded_at", "kind", "operation", "action", "operator", "agent", "system", "via", "amount", "outcome",
		"basis", "refers_to", "reference", "source", "source_id", "evidence", "imported", "entry_sha256",
		"signatures"}
	// OptionalOperatorFields may be present or absent: entries sealed before they existed have
	// neither. entity names the companies (or the trust) an act was done for, as a list; capacity
	// is the role it was done in ("sole member", "manager", "authorized person", "trustee"), as
	// the person acting would state it. Either may be null: the act was for no entity, or the
	// capacity was not recorded.
	OptionalOperatorFields = []string{"entity", "capacity"}
	// Entities are the names entity may hold.
	Entities      = []string{"word", "creator", "spirit", "trust"}
	OperatorVocab = map[string][]string{
		"type":         {TypeOperatorAct, TypeOperatorReport},
		"kind":         {"action", "decision", "attestation"},
		"operation":    entry.Vocab["operation"],
		"time_quality": {"exact", "minute", "estimated"},
		"outcome":      entry.Vocab["outcome"],
		"basis":        {"observed", "reported", "inferred"},
	}
	nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
)

// Writer is who wrote an entry: "company" or "operator/<name>". Company log v1 entries carry no
// writer field; their schema makes them company entries.
func Writer(e entry.Entry) string {
	if e["schema"] == entry.Schema {
		return Company
	}
	return entry.Str(e["writer"])
}

// Type is the entry's record type.
func Type(e entry.Entry) string {
	if e["schema"] == entry.Schema {
		return TypeCompanyAct
	}
	return entry.Str(e["type"])
}

// Time parses an entry's `time`.
func Time(e entry.Entry) (time.Time, error) {
	return time.Parse(time.RFC3339Nano, entry.Str(e["time"]))
}

// Path is where an entry lives in a record repo.
func Path(e entry.Entry) (string, error) {
	t, err := Time(e)
	if err != nil {
		return "", fmt.Errorf("time: %w", err)
	}
	seq, ok := entry.Int(e["seq"])
	h := entry.Str(e["entry_sha256"])
	if !ok || len(h) < 12 {
		return "", fmt.Errorf("entry has no seq or hash")
	}
	t = t.UTC()
	return filepath.Join("entries", t.Format("2006"), t.Format("01"), t.Format("02"),
		fmt.Sprintf("%s-%s-%06d-%s.json", t.Format("150405"), strings.ReplaceAll(Writer(e), "/", "-"), seq, h[:12])), nil
}

// IsRecord reports whether dir holds a record (record.json with this schema).
func IsRecord(dir string) bool {
	b, err := os.ReadFile(filepath.Join(dir, "record.json"))
	if err != nil {
		return false
	}
	var m map[string]any
	return json.Unmarshal(b, &m) == nil && m["schema"] == Schema
}

// Load reads every entry under dir/entries, sorted into the timeline.
func Load(dir string) ([]entry.Entry, error) {
	var out []entry.Entry
	err := filepath.WalkDir(filepath.Join(dir, "entries"), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".json") {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		e, err := entry.Parse(b)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		out = append(out, e)
		return nil
	})
	if err != nil {
		return nil, err
	}
	SortTimeline(out)
	return out, nil
}

// SortTimeline orders entries by time, then writer, then seq: how writers interleave.
func SortTimeline(es []entry.Entry) {
	sort.SliceStable(es, func(i, j int) bool {
		ti, ei := Time(es[i])
		tj, ej := Time(es[j])
		if ei == nil && ej == nil && !ti.Equal(tj) {
			return ti.Before(tj)
		}
		if wi, wj := Writer(es[i]), Writer(es[j]); wi != wj {
			return wi < wj
		}
		si, _ := entry.Int(es[i]["seq"])
		sj, _ := entry.Int(es[j]["seq"])
		return si < sj
	})
}

// Chains groups entries by writer, each in seq order.
func Chains(es []entry.Entry) map[string][]entry.Entry {
	c := map[string][]entry.Entry{}
	for _, e := range es {
		c[Writer(e)] = append(c[Writer(e)], e)
	}
	for _, ch := range c {
		sort.SliceStable(ch, func(i, j int) bool {
			si, _ := entry.Int(ch[i]["seq"])
			sj, _ := entry.Int(ch[j]["seq"])
			return si < sj
		})
	}
	return c
}

// Seal sets an operator entry's entry_sha256 (RFC 8785) and leaves signatures empty, to be added
// by the operator. The hash is the same one entry.BodyHash computes for company entries.
func Seal(e entry.Entry) error {
	h, err := entry.BodyHash(e)
	if err != nil {
		return err
	}
	e["entry_sha256"] = h
	if _, ok := e["signatures"]; !ok {
		e["signatures"] = []any{}
	}
	return nil
}

// Verify checks a whole record and returns problems; empty means it holds. With signatures,
// company entries must be signed by attested keys and operator entries by registry keys, and
// every unsigned operator entry must be imported and covered by a later signed attestation.
func Verify(es []entry.Entry, signatures bool) []string {
	var p []string
	chains := Chains(es)
	writers := make([]string, 0, len(chains))
	for w := range chains {
		writers = append(writers, w)
	}
	sort.Strings(writers)
	reg, regProblems := buildRegistry(es, signatures)
	p = append(p, regProblems...)
	for _, w := range writers {
		ch := chains[w]
		switch {
		case w == Company:
			p = append(p, checkCompany(ch, signatures)...)
		case strings.HasPrefix(w, OperatorPrefix) && nameRE.MatchString(strings.TrimPrefix(w, OperatorPrefix)):
			p = append(p, checkOperator(w, ch, reg, signatures)...)
		default:
			p = append(p, fmt.Sprintf("%d entries with unknown writer %q", len(ch), w))
		}
	}
	p = append(p, checkRefs(chains)...)
	return p
}

func checkCompany(ch []entry.Entry, signatures bool) []string {
	var p []string
	for _, e := range ch {
		if e["schema"] != entry.Schema {
			p = append(p, fmt.Sprintf("company seq %v: schema %v is not %s", e["seq"], e["schema"], entry.Schema))
		}
	}
	for _, s := range entry.VerifyChain(ch, signatures) {
		p = append(p, "company "+s)
	}
	return p
}

func label(w string, e entry.Entry) string { return fmt.Sprintf("%s seq %v", w, e["seq"]) }

func checkOperatorFields(w string, e entry.Entry) []string {
	l := label(w, e)
	if e["schema"] != OperatorSchema {
		return []string{fmt.Sprintf("%s: schema is not %s", l, OperatorSchema)}
	}
	var p []string
	known := map[string]bool{}
	var missing, extra []string
	for _, f := range OperatorFields {
		known[f] = true
		if _, ok := e[f]; !ok {
			missing = append(missing, f)
		}
	}
	for _, f := range OptionalOperatorFields {
		known[f] = true
	}
	for f := range e {
		if !known[f] {
			extra = append(extra, f)
		}
	}
	sort.Strings(extra)
	if len(missing) > 0 || len(extra) > 0 {
		p = append(p, fmt.Sprintf("%s: missing %v extra %v", l, missing, extra))
	}
	for f, allowed := range OperatorVocab {
		if !inList(allowed, e[f]) {
			p = append(p, fmt.Sprintf("%s: %s=%v not in %v", l, f, e[f], allowed))
		}
	}
	p = append(p, checkEntityCapacity(l, e)...)
	if OperatorPrefix+entry.Str(e["operator"]) != w {
		p = append(p, fmt.Sprintf("%s: operator %v does not match writer", l, e["operator"]))
	}
	if _, err := Time(e); err != nil {
		p = append(p, l+": time is not RFC 3339")
	}
	if _, err := time.Parse(time.RFC3339Nano, entry.Str(e["recorded_at"])); err != nil {
		p = append(p, l+": recorded_at is not RFC 3339")
	}
	if e["evidence"] != nil {
		if _, ok := e["evidence"].(map[string]any); !ok {
			p = append(p, l+": evidence is not an object")
		}
	}
	if im := e["imported"]; im != nil {
		m, ok := im.(map[string]any)
		if !ok || entry.Str(m["from"]) == "" {
			p = append(p, l+": imported needs from")
		}
	}
	if e["type"] == TypeOperatorAct && e["imported"] != nil {
		p = append(p, l+": imported entries are operator reports")
	}
	return p
}

func checkOperator(w string, ch []entry.Entry, reg *registry, signatures bool) []string {
	var p []string
	var prev any
	var lastSigned time.Time
	covered := -1 // highest seq covered by a signed attestation
	coverAt := map[int]string{}
	for i, e := range ch {
		l := label(w, e)
		// Imported history may predate its enclosing batch. Only signatures
		// claim an operator key was active at a particular instant.
		if len(Sigs(e)) > 0 {
			at := recordedAt(e)
			if at.IsZero() || at.Before(lastSigned) {
				p = append(p, l+": missing or decreasing signed record time")
			}
			lastSigned = at
		}
		p = append(p, checkOperatorFields(w, e)...)
		h, err := entry.BodyHash(e)
		if err != nil {
			p = append(p, fmt.Sprintf("%s: cannot hash: %v", l, err))
		} else if h != e["entry_sha256"] {
			p = append(p, l+": hash mismatch")
		}
		if seq, ok := entry.Int(e["seq"]); !ok || seq != i || e["prev_entry_sha256"] != prev {
			p = append(p, l+": broken chain")
		}
		prev = e["entry_sha256"]
		sigs, _ := e["signatures"].([]any)
		if signatures && len(sigs) > 0 {
			p = append(p, reg.check(w, e)...)
		}
		if ev, _ := e["evidence"].(map[string]any); e["kind"] == "attestation" && ev["covers"] != nil {
			c, _ := ev["covers"].(map[string]any)
			cs, ok := entry.Int(c["seq"])
			switch {
			case !ok || cs >= i || ch[cs]["entry_sha256"] != c["entry_sha256"]:
				p = append(p, l+": covers names no earlier entry of this chain")
			case len(sigs) > 0 && cs > covered:
				covered = cs
				coverAt[cs] = entry.Str(e["entry_sha256"])
			}
		}
	}
	for i, e := range ch {
		sigs, _ := e["signatures"].([]any)
		if len(sigs) > 0 {
			continue
		}
		switch {
		case e["imported"] == nil:
			if signatures {
				p = append(p, label(w, e)+": unsigned, and not imported")
			}
		case signatures && i > covered:
			p = append(p, label(w, e)+": unsigned import not yet covered by a signed attestation")
		}
	}
	return p
}

// checkRefs: every refers_to names an entry that exists, earlier in the same chain or in another.
func checkRefs(chains map[string][]entry.Entry) []string {
	var p []string
	for w, ch := range chains {
		if w == Company {
			continue // entry.VerifyChain checks company refs
		}
		for _, e := range ch {
			r, ok := e["refers_to"].(map[string]any)
			if e["refers_to"] == nil {
				continue
			}
			tw := entry.Str(r["writer"])
			if tw == "" {
				tw = w
			}
			ts, tsOK := entry.Int(r["seq"])
			seq, _ := entry.Int(e["seq"])
			if !ok || entry.Relations[entry.Str(r["relation"])] == "" || !tsOK || ts >= len(chains[tw]) ||
				(tw == w && ts >= seq) {
				p = append(p, fmt.Sprintf("%s: bad refers_to %v", label(w, e), r))
			}
		}
	}
	return p
}

// checkEntityCapacity checks the optional entity and capacity fields: entity is null or a
// non-empty list of distinct names from Entities; capacity is null or a non-empty string.
func checkEntityCapacity(l string, e entry.Entry) []string {
	var p []string
	if v, ok := e["entity"]; ok && v != nil {
		list, isList := v.([]any)
		if !isList || len(list) == 0 {
			p = append(p, l+": entity is not a non-empty list")
		} else {
			seen := map[string]bool{}
			for _, x := range list {
				if !inList(Entities, x) {
					p = append(p, fmt.Sprintf("%s: entity %v not in %v", l, x, Entities))
				} else if seen[x.(string)] {
					p = append(p, fmt.Sprintf("%s: entity %v listed twice", l, x))
				} else {
					seen[x.(string)] = true
				}
			}
		}
	}
	if v, ok := e["capacity"]; ok && v != nil {
		if s, isStr := v.(string); !isStr || strings.TrimSpace(s) == "" {
			p = append(p, l+": capacity is not a non-empty string")
		}
	}
	return p
}

// ParseEntities reads an entity cell or flag ("Word; Creator", "Coeternal Spirit LLC, trust")
// into the record's form: a list of names from Entities, or nil for an empty cell.
func ParseEntities(cell string) ([]any, error) {
	cell = strings.TrimSpace(cell)
	if cell == "" {
		return nil, nil
	}
	var out []any
	seen := map[string]bool{}
	for _, part := range strings.FieldsFunc(cell, func(r rune) bool { return r == ';' || r == ',' }) {
		n := strings.ToLower(strings.TrimSpace(part))
		n = strings.TrimPrefix(n, "the ")
		n = strings.TrimPrefix(n, "coeternal ")
		n = strings.TrimSuffix(n, " llc")
		n = strings.TrimSpace(n)
		if n == "" {
			continue
		}
		if !inList(Entities, n) {
			return nil, fmt.Errorf("entity %q is not one of %v", strings.TrimSpace(part), Entities)
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func inList(list []string, v any) bool {
	s, ok := v.(string)
	if !ok {
		return false
	}
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// File is an entry's stored form, the same as the company log mirror's: indented JSON with sorted
// keys. Verifiers recompute hashes from the parsed values (RFC 8785), so layout does not matter.
func File(e entry.Entry) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	err := enc.Encode(e)
	return b.Bytes(), err
}

// Write stores entries under dir in the record layout, creating record.json. Existing files with
// the same path must hold the same bytes: a record is append-only.
func Write(dir string, es []entry.Entry) (added int, err error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return 0, err
	}
	if !IsRecord(dir) {
		if err := os.WriteFile(filepath.Join(dir, "record.json"), []byte(`{"schema":"`+Schema+`"}`+"\n"), 0o644); err != nil {
			return 0, err
		}
	}
	for _, e := range es {
		rel, err := Path(e)
		if err != nil {
			return added, err
		}
		b, err := File(e)
		if err != nil {
			return added, err
		}
		full := filepath.Join(dir, rel)
		if old, err := os.ReadFile(full); err == nil {
			if string(old) != string(b) {
				return added, fmt.Errorf("%s exists with different content", rel)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return added, err
		}
		if err := os.WriteFile(full, b, 0o644); err != nil {
			return added, err
		}
		added++
	}
	return added, nil
}

// Sigs reads an entry's signatures.
func Sigs(e entry.Entry) []signing.Signature {
	var out []signing.Signature
	list, _ := e["signatures"].([]any)
	for _, s := range list {
		m, _ := s.(map[string]any)
		out = append(out, signing.Signature{Alg: entry.Str(m["alg"]), PublicKey: entry.Str(m["public_key"]), Sig: entry.Str(m["sig"])})
	}
	return out
}
