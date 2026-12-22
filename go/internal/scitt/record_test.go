package scitt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/record"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
)

// office is a company chain of n entries, each startup naming a new software version.
func office(t *testing.T, seed byte, n int) (*Key, []entry.Entry) {
	t.Helper()
	k := key(t, seed)
	line := signing.PublicKeyLine(k.Public, "")
	keys := []any{map[string]any{"alg": signing.Ed25519, "public_key": line}}
	bound, _ := jcs.Hash(keys)
	var out []entry.Entry
	var prev any
	for i := range n {
		e := entry.Entry{}
		for _, f := range entry.Fields {
			e[f] = nil
		}
		at := entry.FormatTime(time.Date(2026, 12, 5, 12, i, 0, 0, time.UTC))
		e["schema"], e["seq"], e["prev_entry_sha256"], e["time"], e["recorded_at"] = entry.Schema, float64(i), prev, at, at
		e["kind"], e["operation"], e["role"], e["outcome"], e["action"] = "attestation", "attest", "service", "success", "startup"
		e["evidence"] = map[string]any{"signing_keys": keys, "quote_report_data": bound,
			"app": map[string]any{"app_id": "app", "compose_hash": strings.Repeat(string(rune('a'+i)), 4), "os_image_hash": "os"}}
		if err := entry.Seal(e, nil); err != nil {
			t.Fatal(err)
		}
		prev = e["entry_sha256"]
		out = append(out, e)
	}
	return k, out
}

func TestStore(t *testing.T) {
	dir := t.TempDir()
	k, es := office(t, 1, 3)
	if _, err := record.Write(dir, es); err != nil {
		t.Fatal(err)
	}
	logKey := key(t, 2)
	s, err := Create(dir, logKey, "https://example.org/log")
	if err != nil {
		t.Fatal(err)
	}
	var stmts [][]byte
	for _, e := range es {
		b, err := ForEntry(k, e)
		if err != nil {
			t.Fatal(err)
		}
		stmts = append(stmts, b)
	}
	refused := func(why string, st []byte, want string) {
		t.Helper()
		if err := s.Register(es, [][]byte{st}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", why, err)
		}
	}
	forged, _ := ForEntry(key(t, 9), es[0])
	refused("a key the record does not name", forged, "different key")
	about, _, _ := About(es[0])
	about.Location = "elsewhere.json"
	_, file, _ := About(es[0])
	refused("a wrong path", Statement(k, about, file), "wrongly")
	about.Subject = "company/77"
	refused("an entry that is not there", Statement(k, about, file), "not an entry")
	if err := s.Register(es, stmts[:2]); err != nil {
		t.Fatal(err)
	}
	refused("an entry twice", stmts[0], "already")
	head, _ := s.Log.Head(logKey, s.Policy.Issuer, time.Unix(1, 0))
	if err := s.WriteHead(head); err != nil {
		t.Fatal(err)
	}
	if err := s.Register(es, stmts[2:]); err != nil {
		t.Fatal(err)
	}
	s, latest, err := Open(dir, es)
	if err != nil || latest != 3 || s.Log.Size() != 4 {
		t.Fatal(latest, err)
	}
	r, err := s.Log.Receipt(head, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := CheckReceipt(r, stmts[0], logKey.Public); err != nil {
		t.Fatal(err)
	}
	// Taking a statement out, or putting another in its place, is noticed.
	path := filepath.Join(dir, "log", "statements", "000001.cose")
	keep, _ := os.ReadFile(path)
	os.Remove(path)
	if _, _, err := Open(dir, es); err == nil {
		t.Fatal("a missing statement passes")
	}
	os.WriteFile(path, stmts[2], 0o644)
	os.Rename(filepath.Join(dir, "log", "statements", "000003.cose"), filepath.Join(dir, "log", "x"))
	if _, _, err := Open(dir, es); err == nil {
		t.Fatal("a replaced statement passes under the old head")
	}
	os.WriteFile(path, keep, 0o644)
	if _, _, err := Open(dir, es); err != nil {
		t.Fatal(err)
	}
}

func TestOfficeKeys(t *testing.T) {
	_, es := office(t, 1, 3)
	keys := OfficeKeys(es)
	if len(keys) != 1 || len(keys[0].Measurements) != 3 || keys[0].Measurements[2].ComposeHash != "cccc" {
		t.Fatalf("%+v", keys)
	}
}
