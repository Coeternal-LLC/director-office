package scitt

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/record"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
)

// WriterBase is where writers' addresses live: WriterBase + "company", WriterBase + "operator/rachel".
const WriterBase = "https://github.com/Coeternal-LLC/company-log/writers/"

// About is the subject of the statement on an entry of the record, and the entry file's bytes.
func About(e entry.Entry) (Subject, []byte, error) {
	path, err := record.Path(e)
	if err != nil {
		return Subject{}, nil, err
	}
	seq, _ := entry.Int(e["seq"])
	file, err := record.File(e)
	w := record.Writer(e)
	return Subject{WriterBase + w, fmt.Sprintf("%s/%d", w, seq), filepath.ToSlash(path)}, file, err
}

// ForEntry is the statement on an entry of the record.
func ForEntry(k *Key, e entry.Entry) ([]byte, error) {
	about, file, err := About(e)
	if err != nil {
		return nil, err
	}
	return Statement(k, about, file), nil
}

// OfficeKey describes one key of the office in the terms of the IETF's RATS architecture (RFC 9334).
// The office is the attester. Its startup entry holds the evidence: a hardware quote that commits to
// the office's keys. Whoever checks the quote against the maker's roots (endorsements) and the
// approved software (reference values) is the verifier, and that check's outcome is the attestation
// result. Clause 10.1 of the charter asks for that result. This type reports only the evidence.
type OfficeKey struct {
	Key          signing.Key `json:"key"`
	AppID        string      `json:"app_id"`       // which app the platform gave the key to
	Measurements []Measured  `json:"measurements"` // the software seen holding it, oldest first
}

type Measured struct {
	ComposeHash string `json:"compose_hash"`
	OSImageHash string `json:"os_image_hash"`
	EvidenceSeq int    `json:"evidence_seq"`   // the startup entry with the quote
	Evidence    string `json:"evidence_entry"` // its entry_sha256
	RecordedAt  string `json:"recorded_at"`
}

// OfficeKeys lists the keys in the company's attestation entries, in order of first appearance.
func OfficeKeys(es []entry.Entry) []OfficeKey {
	var out []OfficeKey
	at := map[signing.Key]int{}
	for _, e := range record.Chains(es)[record.Company] {
		ev, _ := e["evidence"].(map[string]any)
		list, _ := ev["signing_keys"].([]any)
		if e["kind"] != "attestation" || len(list) == 0 {
			continue
		}
		app, _ := ev["app"].(map[string]any)
		seq, _ := entry.Int(e["seq"])
		for _, v := range list {
			m, _ := v.(map[string]any)
			k := signing.Key{Alg: entry.Str(m["alg"]), PublicKey: entry.Str(m["public_key"])}
			i, seen := at[k]
			if !seen {
				i, at[k] = len(out), len(out)
				out = append(out, OfficeKey{Key: k, AppID: entry.Str(app["app_id"])})
			}
			out[i].Measurements = append(out[i].Measurements, Measured{entry.Str(app["compose_hash"]),
				entry.Str(app["os_image_hash"]), seq, entry.Str(e["entry_sha256"]), entry.Str(e["recorded_at"])})
		}
	}
	return out
}

// admission is what registration needs to know about a record.
type admission struct {
	entries map[string]entry.Entry // by statement subject
	keys    map[string][]ed25519.PublicKey
}

func newAdmission(es []entry.Entry) (*admission, error) {
	a := &admission{map[string]entry.Entry{}, map[string][]ed25519.PublicKey{}}
	for _, e := range es {
		about, _, err := About(e)
		if err != nil {
			return nil, err
		}
		a.entries[about.Subject] = e
		w := record.Writer(e)
		if _, done := a.keys[w]; !done {
			a.keys[w] = writerKeys(es, w, entry.Str(e["operator"]))
		}
	}
	return a, nil
}

// writerKeys are the Ed25519 keys the record has named for a writer, at any time: a check made
// today of a statement registered long ago must still pass. A key revoked since could only have
// signed a statement about an entry that is in the record anyway.
func writerKeys(es []entry.Entry, writer, operator string) []ed25519.PublicKey {
	var keys []signing.Key
	if writer == record.Company {
		for _, k := range OfficeKeys(es) {
			keys = append(keys, k.Key)
		}
	} else {
		keys = record.NamedKeys(es, operator)
	}
	var out []ed25519.PublicKey
	for _, k := range keys {
		if k.Alg == signing.Ed25519 {
			if pub, err := signing.ParsePublicKeyLine(k.PublicKey); err == nil {
				out = append(out, pub)
			}
		}
	}
	return out
}

// Policy is the registration policy. It is the first file the log registers (RFC 9943 section 6).
type Policy struct {
	Schema    string `json:"schema"`
	Issuer    string `json:"issuer"`     // the log's address
	PublicKey string `json:"public_key"` // the log's key, hex Ed25519
	Admits    string `json:"admits"`
}

const (
	PolicySchema = "coeternal.log.policy/v1"
	PolicyAdmits = "A statement about one entry of the company record, signed by a key that the record has named for that entry's writer. Each entry once."
	policyFile   = "log/policy.json"
)

// Store is a log kept as files in a record repo:
//
//	log/policy.json            the policy, and the log's key
//	log/statements/000000.cose each registered statement, in order; the first is on the policy
//	log/heads/000705.cose      a head, named by its size
type Store struct {
	Dir    string
	Policy Policy
	Key    ed25519.PublicKey
	Log    *Log
	seen   map[string]bool
}

func Create(dir string, k *Key, issuer string) (*Store, error) {
	if _, err := os.Stat(filepath.Join(dir, policyFile)); err == nil {
		return nil, errors.New("this record already has a log")
	}
	p := Policy{PolicySchema, issuer, hex.EncodeToString(k.Public), PolicyAdmits}
	b, _ := json.MarshalIndent(p, "", "  ")
	b = append(b, '\n')
	s := &Store{dir, p, k.Public, &Log{}, map[string]bool{}}
	if err := writeNew(filepath.Join(dir, policyFile), b); err != nil {
		return nil, err
	}
	return s, s.add(Statement(k, Subject{issuer, "policy", policyFile}, b))
}

func writeNew(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func (s *Store) add(stmt []byte) error {
	i, err := s.Log.Register(stmt)
	if err != nil {
		return err
	}
	return writeNew(filepath.Join(s.Dir, "log", "statements", fmt.Sprintf("%06d.cose", i)), s.Log.Statements[i])
}

// admit applies the policy to one statement.
func (s *Store) admit(a *admission, stmt []byte) (string, error) {
	p, err := parse(stmt)
	if err != nil {
		return "", err
	}
	c, _ := p.headers[hClaims].(map[int64]any)
	sub, _ := c[claimSub].(string)
	e := a.entries[sub]
	if e == nil {
		return sub, fmt.Errorf("%q is not an entry of the record", sub)
	}
	if s.seen[sub] {
		return sub, fmt.Errorf("%s is already registered", sub)
	}
	want, file, err := About(e)
	if err != nil {
		return sub, err
	}
	last := errors.New("the record names no key for this writer")
	for _, pub := range a.keys[record.Writer(e)] {
		var got Subject
		if got, last = CheckStatement(stmt, pub, file); last == nil {
			if got != want {
				return sub, fmt.Errorf("%s: statement describes the entry wrongly", sub)
			}
			return sub, nil
		}
	}
	return sub, fmt.Errorf("%s: %w", sub, last)
}

// Register admits statements under the policy and appends them. It stops at the first refusal.
func (s *Store) Register(es []entry.Entry, stmts [][]byte) error {
	a, err := newAdmission(es)
	if err != nil {
		return err
	}
	for _, stmt := range stmts {
		sub, err := s.admit(a, stmt)
		if err != nil {
			return err
		}
		if err := s.add(stmt); err != nil {
			return err
		}
		s.seen[sub] = true
	}
	return nil
}

func (s *Store) WriteHead(head []byte) error {
	n, err := s.Log.CheckHead(head, s.Key)
	if err != nil {
		return err
	}
	return writeNew(filepath.Join(s.Dir, "log", "heads", fmt.Sprintf("%06d.cose", n)), head)
}

// Open reads a log and checks all of it: every statement under the policy, every head.
// It returns the size of the latest head, 0 when there is none.
func Open(dir string, es []entry.Entry) (*Store, int, error) {
	b, err := os.ReadFile(filepath.Join(dir, policyFile))
	if err != nil {
		return nil, 0, err
	}
	s := &Store{Dir: dir, Log: &Log{}, seen: map[string]bool{}}
	if err := json.Unmarshal(b, &s.Policy); err != nil {
		return nil, 0, err
	}
	key, err := hex.DecodeString(s.Policy.PublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize || s.Policy.Schema != PolicySchema {
		return nil, 0, errors.New("the policy names no usable key")
	}
	s.Key = key
	a, err := newAdmission(es)
	if err != nil {
		return nil, 0, err
	}
	files, err := os.ReadDir(filepath.Join(dir, "log", "statements"))
	if err != nil {
		return nil, 0, err
	}
	for i, f := range files {
		if f.Name() != fmt.Sprintf("%06d.cose", i) {
			return nil, 0, fmt.Errorf("statement %06d is missing", i)
		}
		stmt, err := os.ReadFile(filepath.Join(dir, "log", "statements", f.Name()))
		if err != nil {
			return nil, 0, err
		}
		if i == 0 {
			if _, err := CheckStatement(stmt, s.Key, b); err != nil {
				return nil, 0, fmt.Errorf("policy: %w", err)
			}
		} else {
			sub, err := s.admit(a, stmt)
			if err != nil {
				return nil, 0, fmt.Errorf("statement %d: %w", i, err)
			}
			s.seen[sub] = true
		}
		if _, err := s.Log.Register(stmt); err != nil {
			return nil, 0, err
		}
		if !bytes.Equal(s.Log.Statements[i], stmt) {
			return nil, 0, fmt.Errorf("statement %d is stored with receipts inside", i)
		}
	}
	latest := 0
	heads, err := os.ReadDir(filepath.Join(dir, "log", "heads"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, 0, err
	}
	for _, f := range heads {
		h, err := os.ReadFile(filepath.Join(dir, "log", "heads", f.Name()))
		if err != nil {
			return nil, 0, err
		}
		n, err := s.Log.CheckHead(h, s.Key)
		if err != nil {
			return nil, 0, fmt.Errorf("head %s: %w", f.Name(), err)
		}
		if f.Name() != fmt.Sprintf("%06d.cose", n) {
			return nil, 0, fmt.Errorf("head %s is for %d statements", f.Name(), n)
		}
		latest = max(latest, n)
	}
	return s, latest, nil
}
