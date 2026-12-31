// Package private keeps what company entries withhold. A withheld value becomes a marker carrying a
// salted commitment; the value, its salt and any full model request go into a private file for
// that entry, encrypted with age to post-quantum hybrid recipients (the people who may read the
// private record). The office can write these files but not read them back. See docs/record.md.
package private

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"unicode/utf8"

	"filippo.io/age"
	"filippo.io/age/armor"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

const Schema = "coeternal.private/v1"

// Withheld is the marker kind for customer and other private values.
const Withheld = "private"

// Commit replaces value with a marker {"withheld": "private", "commitment": c}, where
// c = sha256(RFC 8785 {"salt": salt, "value": value}) with a fresh 32-byte salt. The opening,
// {commitment, salt, value}, goes into the entry's private file.
func Commit(value any) (marker, opening map[string]any, err error) {
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, nil, err
	}
	s := hex.EncodeToString(salt)
	plain, err := jcs.Plain(value)
	if err != nil {
		return nil, nil, err
	}
	c, err := jcs.Hash(map[string]any{"salt": s, "value": plain})
	if err != nil {
		return nil, nil, err
	}
	return map[string]any{"withheld": Withheld, "commitment": c},
		map[string]any{"commitment": c, "salt": s, "value": plain}, nil
}

// CheckOpening says whether an opening's salt and value hash to its commitment.
func CheckOpening(op map[string]any) error {
	c, err := jcs.Hash(map[string]any{"salt": op["salt"], "value": op["value"]})
	if err != nil {
		return err
	}
	if c != op["commitment"] {
		return fmt.Errorf("opening does not match commitment %v", op["commitment"])
	}
	return nil
}

// Part is what one entry withholds: openings of its markers, and the full body of a model request
// logged without it (request_sha256 in the entry commits to it).
type Part struct {
	Openings    []map[string]any
	RequestBody any
	// Responses: vendor response bodies an entry records only by hash (evidence.fetches[i].
	// response_sha256), each {response_sha256, body} with body as text, or base64 when not UTF-8.
	Responses []map[string]any
}

func (p *Part) Empty() bool {
	return p == nil || (len(p.Openings) == 0 && p.RequestBody == nil && len(p.Responses) == 0)
}

// ParseRecipients reads age recipients, one per line; blank lines and # comments are skipped.
// Only post-quantum hybrid recipients (age1pq1...) are accepted.
func ParseRecipients(text string) ([]age.Recipient, []string, error) {
	var rs []age.Recipient
	var names []string
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 64*1024), 64*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		r, err := age.ParseHybridRecipient(line)
		if err != nil {
			return nil, nil, fmt.Errorf("recipient %.20s...: %w (only age1pq1 post-quantum recipients)", line, err)
		}
		rs = append(rs, r)
		names = append(names, line)
	}
	if err := sc.Err(); err != nil {
		return nil, nil, err
	}
	if len(rs) == 0 {
		return nil, nil, fmt.Errorf("no recipients")
	}
	return rs, names, nil
}

// LoadRecipients reads a recipients file.
func LoadRecipients(path string) ([]age.Recipient, []string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	return ParseRecipients(string(b))
}

// File builds the plaintext of an entry's private file.
func File(writer string, e entry.Entry, p *Part) map[string]any {
	ops := make([]any, len(p.Openings))
	for i, o := range p.Openings {
		ops[i] = o
	}
	resps := make([]any, len(p.Responses))
	for i, r := range p.Responses {
		resps[i] = r
	}
	return map[string]any{"schema": Schema, "writer": writer, "seq": e["seq"], "entry_sha256": e["entry_sha256"],
		"openings": ops, "request_body": p.RequestBody, "responses": resps}
}

// Seal encrypts a private file to recipients, ASCII-armored.
func Seal(file map[string]any, recipients []age.Recipient) ([]byte, error) {
	plain, err := jcs.Marshal(file)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	aw := armor.NewWriter(&buf)
	w, err := age.Encrypt(aw, recipients...)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(plain); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	if err := aw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Open decrypts a private file with an age identity.
func Open(ciphertext []byte, ids ...age.Identity) (map[string]any, error) {
	r, err := age.Decrypt(armor.NewReader(bytes.NewReader(ciphertext)), ids...)
	if err != nil {
		return nil, err
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	v, err := jcs.Decode(b)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("private file is not an object")
	}
	return m, nil
}

// Markers lists the commitments of every withheld marker in v.
func Markers(v any) []string {
	var out []string
	var walk func(any)
	walk = func(x any) {
		switch t := x.(type) {
		case map[string]any:
			if t["withheld"] == Withheld {
				if c := entry.Str(t["commitment"]); c != "" {
					out = append(out, c)
				}
				return
			}
			for _, e := range t {
				walk(e)
			}
		case []any:
			for _, e := range t {
				walk(e)
			}
		}
	}
	walk(v)
	sort.Strings(out)
	return out
}

// Check compares an opened private file with its entry: same entry, every opening valid, every
// marker in the entry's output opened, and the request body hashing to model_call.request_sha256.
func Check(file map[string]any, e entry.Entry) []string {
	var p []string
	if file["schema"] != Schema || file["entry_sha256"] != e["entry_sha256"] || file["seq"] != e["seq"] {
		return []string{fmt.Sprintf("private file for seq %v does not belong to this entry", file["seq"])}
	}
	opened := map[string]bool{}
	ops, _ := file["openings"].([]any)
	for _, o := range ops {
		om, _ := o.(map[string]any)
		if err := CheckOpening(om); err != nil {
			p = append(p, fmt.Sprintf("seq %v: %v", e["seq"], err))
			continue
		}
		opened[entry.Str(om["commitment"])] = true
	}
	for _, c := range Markers(e["output"]) {
		if !opened[c] {
			p = append(p, fmt.Sprintf("seq %v: withheld value %.12s has no opening", e["seq"], c))
		}
	}
	resps, _ := file["responses"].([]any)
	want := map[string]bool{}
	if ev, ok := e["evidence"].(map[string]any); ok {
		fetches, _ := ev["fetches"].([]any)
		for _, f := range fetches {
			fm, _ := f.(map[string]any)
			if h := entry.Str(fm["response_sha256"]); h != "" {
				want[h] = true
			}
		}
	}
	for _, r := range resps {
		rm, _ := r.(map[string]any)
		b, err := ResponseBytes(rm)
		sum := sha256.Sum256(b)
		if err != nil || hex.EncodeToString(sum[:]) != rm["response_sha256"] || !want[entry.Str(rm["response_sha256"])] {
			p = append(p, fmt.Sprintf("seq %v: a response body does not match a fetch the entry records", e["seq"]))
		}
		delete(want, entry.Str(rm["response_sha256"]))
	}
	for h := range want {
		p = append(p, fmt.Sprintf("seq %v: no body for fetched response %.12s", e["seq"], h))
	}
	if file["request_body"] != nil {
		mc, _ := e["model_call"].(map[string]any)
		if h, err := jcs.Hash(file["request_body"]); err != nil || h != mc["request_sha256"] {
			p = append(p, fmt.Sprintf("seq %v: request body does not hash to request_sha256", e["seq"]))
		}
	}
	return p
}

// Guard keeps the office's own secrets out of entries and private files: API keys, trigger tokens
// and key material, in the encodings they would show up in.
type Guard struct{ secrets []string }

// Add registers secret strings; anything shorter than 12 characters is ignored as too likely to
// match ordinary text.
func (g *Guard) Add(ss ...string) {
	for _, s := range ss {
		if len(s) >= 12 {
			g.secrets = append(g.secrets, s)
		}
	}
	sort.Slice(g.secrets, func(i, j int) bool { return len(g.secrets[i]) > len(g.secrets[j]) })
}

// AddBytes registers key material in hex and base64 forms.
func (g *Guard) AddBytes(b []byte) {
	if len(b) == 0 {
		return
	}
	g.Add(hex.EncodeToString(b), strings.ToUpper(hex.EncodeToString(b)), base64.StdEncoding.EncodeToString(b),
		base64.RawStdEncoding.EncodeToString(b), base64.URLEncoding.EncodeToString(b),
		base64.RawURLEncoding.EncodeToString(b))
}

// AddEnv registers the values of environment variables whose names say they are secret.
func (g *Guard) AddEnv(environ []string) {
	for _, kv := range environ {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		u := strings.ToUpper(k)
		for _, w := range []string{"KEY", "TOKEN", "SECRET", "PASSWORD", "PASSPHRASE", "CREDENTIAL", "RECORDS_RESEND_", "_BEARER", "RPC_URL"} {
			if strings.Contains(u, w) && !strings.HasSuffix(u, "_SHA256") {
				g.Add(v)
				break
			}
		}
	}
}

// Replacement is what a secret becomes.
const Replacement = "[office secret withheld]"

// Clean returns v with every registered secret replaced inside strings and map keys, and how many
// replacements were made.
func (g *Guard) Clean(v any) (any, int) {
	if g == nil || len(g.secrets) == 0 {
		return v, 0
	}
	n := 0
	str := func(s string) string {
		for _, sec := range g.secrets {
			if strings.Contains(s, sec) {
				n += strings.Count(s, sec)
				s = strings.ReplaceAll(s, sec, Replacement)
			}
		}
		return s
	}
	var walk func(any) any
	walk = func(x any) any {
		switch t := x.(type) {
		case string:
			return str(t)
		case map[string]any:
			out := make(map[string]any, len(t))
			for k, e := range t {
				out[str(k)] = walk(e)
			}
			return out
		case []any:
			out := make([]any, len(t))
			for i, e := range t {
				out[i] = walk(e)
			}
			return out
		}
		return x
	}
	out := walk(v)
	return out, n
}

// ResponseBody is how a vendor response body is kept in a private file.
func ResponseBody(b []byte) map[string]any {
	sum := sha256.Sum256(b)
	out := map[string]any{"response_sha256": hex.EncodeToString(sum[:])}
	if utf8.Valid(b) {
		out["body"] = string(b)
	} else {
		out["body_base64"] = base64.StdEncoding.EncodeToString(b)
	}
	return out
}

// ResponseBytes is the inverse of ResponseBody.
func ResponseBytes(m map[string]any) ([]byte, error) {
	if s, ok := m["body"].(string); ok {
		return []byte(s), nil
	}
	return base64.StdEncoding.DecodeString(entry.Str(m["body_base64"]))
}
