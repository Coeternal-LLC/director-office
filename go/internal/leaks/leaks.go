// Package leaks checks the public record for what must never be in it: personal data of operators
// and customers. Entries are written public-safe at the source (withheld markers, private files),
// so this is the check that the source did its job, run before anything is published.
//
// It flags email addresses, card numbers or their last digits, private mailbox references, links
// to Claude sessions or chats, links to private Drive or Docs files, and Ethereum addresses that
// are not the company's (those named in the office's own attestations, or listed in the repo's
// public-allowlist.json). Encrypted private files are not scanned; they are meant to hold these.
package leaks

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

// AllowFile, at a repo's root, lists addresses and emails that are the company's and may appear:
// {"addresses": ["0x..."], "emails": ["..."]}.
const AllowFile = "public-allowlist.json"

var patterns = []struct {
	re   *regexp.Regexp
	what string
}{
	{regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`), "email address"},
	{regexp.MustCompile(`(?i)\b(?:ending|ends in|last four|last 4)\s*:?\s*\d{4}\b`), "card digits"},
	{regexp.MustCompile(`(?:^|[^0-9A-Za-z._-])\d{13,19}(?:[^0-9A-Za-z_-]|$)`), "card or account number"},
	{regexp.MustCompile(`\bSpark\s+\d+`), "private mailbox reference"},
	{regexp.MustCompile(`claude\.ai/(?:code/session_|chat/|share/)`), "Claude session or chat link"},
	{regexp.MustCompile(`(?:docs|drive)\.google\.com/`), "Google Drive or Docs link"},
}

// Match whole hex runs and leave both delimiters for adjacent addresses.
// A 32-byte transaction hash must not be read as a 20-byte address.
var address = regexp.MustCompile(`(?i)0x[0-9a-f]+`)

func (a Allow) allowAddresses(text string) {
	for _, m := range address.FindAllString(text, -1) {
		if len(m) == 42 {
			a.Addresses[strings.ToLower(m)] = true
		}
	}
}

// Allow is what may appear.
type Allow struct {
	Addresses map[string]bool // lowercased
	Emails    map[string]bool // lowercased
}

// LoadAllow reads a repo's allowlist (missing file: nothing extra allowed).
func LoadAllow(repo string) (Allow, error) {
	a := Allow{Addresses: map[string]bool{}, Emails: map[string]bool{}}
	b, err := os.ReadFile(filepath.Join(repo, AllowFile))
	if os.IsNotExist(err) {
		return a, nil
	}
	if err != nil {
		return a, err
	}
	var doc struct{ Addresses, Emails []string }
	if err := json.Unmarshal(b, &doc); err != nil {
		return a, fmt.Errorf("%s: %w", AllowFile, err)
	}
	for _, x := range doc.Addresses {
		a.Addresses[strings.ToLower(x)] = true
	}
	for _, x := range doc.Emails {
		a.Emails[strings.ToLower(x)] = true
	}
	return a, nil
}

// AllowAttested adds the accounts the office's own attestation entries name.
func (a Allow) AllowAttested(es []entry.Entry) {
	for _, e := range es {
		if e["kind"] != "attestation" {
			continue
		}
		ev, _ := e["evidence"].(map[string]any)
		accts, _ := ev["accounts"].([]any)
		for _, x := range accts {
			b, _ := jcs.Marshal(x)
			a.allowAddresses(string(b))
		}
	}
}

// AllowText adds every address and email in text, for text the company itself publishes.
func (a Allow) AllowText(text string) {
	a.allowAddresses(text)
	for _, p := range patterns {
		if p.what == "email address" {
			for _, m := range p.re.FindAllString(text, -1) {
				a.Emails[strings.ToLower(m)] = true
			}
		}
	}
}

// ShopActionPrefix starts the action of the shop's own entries ("shop order", "shop sweep").
//
// Buyer wallets are public by decision (Rachel, Dec 5 2026): a buyer pays from their wallet on a
// public chain, so the payment already ties that address to the company's receiving address for
// anyone who looks, and the record repeating it reveals nothing new. Every address in a company
// entry whose action starts with "shop " is therefore allowed: the buyer's wallet, and the
// company's own receiving and treasury addresses. Inscriptions and any other text a buyer
// writes stay withheld (private files), and none of the other checks are relaxed for these
// entries.
const ShopActionPrefix = "shop "

// Finding is one leak.
type Finding struct {
	Where, What, Text string
}

func (f Finding) String() string { return fmt.Sprintf("%s: %s (%s)", f.Where, f.What, f.Text) }

// escape is one JSON string escape.
var escape = regexp.MustCompile(`\\(?:[nrtbf"\\/]|u[0-9A-Fa-f]{4})`)

// unescape undoes JSON string escapes, however deeply nested. The log keeps model requests and
// tool results as JSON text inside strings, where the escape runs into what follows it: a line
// break and then "@app.route" looked like the address "n@app.route", and a card number on a new
// line was missed because an "n" came right before it.
func unescape(s string) string {
	for i := 0; i < 8 && strings.Contains(s, `\`); i++ {
		next := escape.ReplaceAllStringFunc(s, func(m string) string {
			if u, err := strconv.Unquote(`"` + strings.ReplaceAll(m, `\/`, `/`) + `"`); err == nil {
				return u
			}
			return m
		})
		if next == s {
			break
		}
		s = next
	}
	return s
}

// Scan checks every string in v (keys too), labelling findings with where. Addresses in the
// shop's own entries are allowed (see ShopActionPrefix).
var digest = regexp.MustCompile(`^[0-9a-f]{64}$`)

func marker(t map[string]any) bool {
	return len(t) == 2 && t["withheld"] == "private" && digest.MatchString(entry.Str(t["commitment"]))
}

func Scan(where string, v any, allow Allow) []Finding {
	if m, ok := v.(map[string]any); ok && m["schema"] == entry.Schema && strings.HasPrefix(entry.Str(m["action"]), ShopActionPrefix) {
		allow = allowAll(allow)
	}
	var out []Finding
	var walk func(path string, x any)
	check := func(path, s string) {
		s = unescape(s)
		for _, p := range patterns {
			for _, m := range p.re.FindAllString(s, -1) {
				if p.what == "email address" && allow.Emails[strings.ToLower(m)] {
					continue
				}
				out = append(out, Finding{where + path, p.what, clip(m)})
			}
		}
		for _, m := range address.FindAllString(s, -1) {
			if len(m) == 42 && allow.Addresses != nil && !allow.Addresses[strings.ToLower(m)] {
				out = append(out, Finding{where + path, "address that is not the company's", clip(m)})
			}
		}
	}
	walk = func(path string, x any) {
		switch t := x.(type) {
		case string:
			check(path, t)
		case map[string]any:
			if marker(t) {
				return // a withheld marker: the value is elsewhere, encrypted
			}
			keys := make([]string, 0, len(t))
			for k := range t {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				check(path+"."+k+"(key)", k)
				walk(path+"."+k, t[k])
			}
		case []any:
			for i, e := range t {
				walk(fmt.Sprintf("%s[%d]", path, i), e)
			}
		}
	}
	walk("", v)
	return out
}

// Redact returns v with everything Scan would flag replaced by a note of what it was. JSON text
// inside a string is redacted as JSON, so it still parses.
func Redact(v any, allow Allow) any {
	switch t := v.(type) {
	case string:
		return redactText(t, allow)
	case map[string]any:
		if marker(t) {
			return t
		}
		out := make(map[string]any, len(t))
		for k, x := range t {
			out[redactText(k, allow)] = Redact(x, allow)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = Redact(x, allow)
		}
		return out
	}
	return v
}

func redactText(s string, allow Allow) string {
	if len(Scan("", s, allow)) == 0 {
		return s
	}
	if c := strings.TrimSpace(s); strings.HasPrefix(c, "{") || strings.HasPrefix(c, "[") {
		if inner, err := jcs.Decode([]byte(c)); err == nil {
			if b, err := jcs.Encode(Redact(inner, allow)); err == nil && len(Scan("", string(b), allow)) == 0 {
				return string(b)
			}
		}
	}
	out := s
	for _, p := range patterns {
		out = p.re.ReplaceAllStringFunc(out, func(m string) string {
			if p.what == "email address" && allow.Emails[strings.ToLower(m)] {
				return m
			}
			return " [withheld: " + p.what + "] "
		})
	}
	if allow.Addresses != nil {
		out = address.ReplaceAllStringFunc(out, func(m string) string {
			if len(m) != 42 || allow.Addresses[strings.ToLower(m)] {
				return m
			}
			return "[withheld: address that is not the company's]"
		})
	}
	if len(Scan("", out, allow)) != 0 { // hidden by escapes: give up the whole text
		return "[withheld: text that may hold personal data]"
	}
	return out
}

// clip shows a finding without repeating all of it.
func clip(s string) string {
	if len(s) <= 8 {
		return s[:min(len(s), 3)] + "…"
	}
	return s[:6] + "…" + s[len(s)-2:]
}

// ScanRepo checks a public record repo: entries/ and observations/ (not private/).
func ScanRepo(repo string) ([]Finding, error) {
	allow, err := LoadAllow(repo)
	if err != nil {
		return nil, err
	}
	var all []entry.Entry
	var files []string
	for _, dir := range []string{"entries", "observations"} {
		root := filepath.Join(repo, dir)
		err = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				if p == root && os.IsNotExist(err) {
					return nil
				}
				return err
			}
			if d.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("linked source: %s", p)
			}
			if !d.IsDir() && (strings.HasSuffix(p, ".json") || strings.HasSuffix(p, ".jsonl")) &&
				!strings.Contains(p, "github-jwks") {
				files = append(files, p)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(files)
	parsed := map[string][]any{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		for i, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			if strings.HasSuffix(f, ".json") && i == 0 {
				line = string(b)
			}
			v, err := jcs.Decode([]byte(line))
			if err != nil {
				return nil, fmt.Errorf("%s: %w", f, err)
			}
			parsed[f] = append(parsed[f], v)
			if m, ok := v.(map[string]any); ok && m["entry_sha256"] != nil {
				all = append(all, entry.Entry(m))
			}
			if strings.HasSuffix(f, ".json") {
				break
			}
		}
	}
	allow.AllowAttested(all)
	var out []Finding
	for _, f := range files {
		rel, _ := filepath.Rel(repo, f)
		for i, v := range parsed[f] {
			where := rel
			if strings.HasSuffix(f, ".jsonl") {
				where = fmt.Sprintf("%s line %d", rel, i+1)
				if m, ok := v.(map[string]any); ok {
					delete(m, "github_oidc_token") // GitHub's token is meant to be public
					v = m
				}
			}
			out = append(out, Scan(where, v, allow)...)
		}
	}
	return out, nil
}

// allowAll is allow with every address permitted (Addresses nil means all).
func allowAll(a Allow) Allow { return Allow{Addresses: nil, Emails: a.Emails} }
