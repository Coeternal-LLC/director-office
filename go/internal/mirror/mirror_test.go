package mirror

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/record"
)

// log builds n unsigned, chained entries.
func log(t *testing.T, n int) []entry.Entry {
	var out []entry.Entry
	var prev any
	for i := 0; i < n; i++ {
		e := entry.Entry{}
		for _, f := range entry.Fields {
			e[f] = nil
		}
		e["schema"], e["seq"], e["prev_entry_sha256"] = entry.Schema, float64(i), prev
		e["time"], e["recorded_at"], e["kind"], e["operation"] = "2026-12-05T00:00:00.000+00:00", "2026-12-05T00:00:00.000+00:00", "attestation", "attest"
		e["action"], e["role"], e["system"], e["outcome"] = "test", "service", "test", "success"
		if err := entry.Seal(e, nil); err != nil {
			t.Fatal(err)
		}
		prev = e["entry_sha256"]
		out = append(out, e)
	}
	return out
}

// office serves entries the way /entries does.
func office(t *testing.T, entries *[]entry.Entry) string {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		from, _ := strconv.Atoi(r.URL.Query().Get("from"))
		for _, e := range (*entries)[min(from, len(*entries)):] {
			b, _ := jcs.Encode(e)
			w.Write(append(b, '\n'))
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestMirrorCopiesOnlyCheckedNewEntries(t *testing.T) {
	entries := log(t, 3)
	src, repo := office(t, &entries), t.TempDir()

	got, err := Run(src, repo, false)
	if err != nil || len(got) != 3 {
		t.Fatalf("first run: %d %v", len(got), err)
	}
	if _, err := os.Stat(filepath.Join(repo, entry.RepoPath(entries[2]))); err != nil {
		t.Fatal(err)
	}
	if got, err := Run(src, repo, false); err != nil || len(got) != 0 {
		t.Fatalf("nothing new: %d %v", len(got), err)
	}

	// A source whose new entry breaks the chain is refused and nothing is written.
	bad := log(t, 4)[3]
	bad["prev_entry_sha256"] = "not the previous hash"
	entry.Seal(bad, nil)
	entries = append(entries, bad)
	var ce *CheckError
	if _, err := Run(src, repo, false); !errors.As(err, &ce) {
		t.Fatalf("broken source accepted: %v", err)
	}
	if _, err := os.Stat(filepath.Join(repo, entry.RepoPath(bad))); !os.IsNotExist(err) {
		t.Fatal("refused entry was written")
	}

	var ue *UnreachableError
	if _, err := Run("http://127.0.0.1:1", repo, false); !errors.As(err, &ue) {
		t.Fatalf("unreachable source: %v", err)
	}
}

func TestMirrorPrivateFiles(t *testing.T) {
	entries := log(t, 2)
	files := map[int]string{0: "-----BEGIN AGE ENCRYPTED FILE-----\nabc\n-----END AGE ENCRYPTED FILE-----\n",
		1: "not age", 5: "-----BEGIN AGE ENCRYPTED FILE-----\nlater\n"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/entries":
			for _, e := range entries {
				b, _ := jcs.Encode(e)
				w.Write(append(b, '\n'))
			}
		case r.URL.Path == "/private":
			w.Write([]byte(`{"seqs":[0,5]}`))
		case strings.HasPrefix(r.URL.Path, "/private/"):
			n, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/private/"))
			w.Write([]byte(files[n]))
		}
	}))
	t.Cleanup(srv.Close)
	repo := t.TempDir()
	if _, err := Run(srv.URL, repo, false); err != nil {
		t.Fatal(err)
	}
	added, err := RunPrivate(srv.URL, repo)
	if err != nil || len(added) != 1 || added[0] != 0 {
		t.Fatalf("want only seq 0 (seq 5 has no mirrored entry yet): %v %v", added, err)
	}
	b, _ := os.ReadFile(filepath.Join(repo, PrivateDir, "000000.age"))
	if string(b) != files[0] {
		t.Fatal("private file not copied as served")
	}
	if again, err := RunPrivate(srv.URL, repo); err != nil || len(again) != 0 {
		t.Fatal("an existing private file must not be fetched again", again, err)
	}
	// a file that is not age is refused
	files[0] = "not age"
	os.Remove(filepath.Join(repo, PrivateDir, "000000.age"))
	var ce *CheckError
	if _, err := RunPrivate(srv.URL, repo); !errors.As(err, &ce) {
		t.Fatalf("a non-age file was accepted: %v", err)
	}
}

func TestMirrorIntoRecord(t *testing.T) {
	entries := log(t, 3)
	src, repo := office(t, &entries), t.TempDir()
	// A record holding the first company entry and one operator entry.
	if _, err := record.Write(repo, entries[:1]); err != nil {
		t.Fatal(err)
	}
	op := entry.Entry{}
	for _, f := range record.OperatorFields {
		op[f] = nil
	}
	for k, v := range map[string]any{"schema": record.OperatorSchema, "writer": "operator/rachel", "operator": "rachel",
		"seq": 0.0, "type": record.TypeOperatorReport, "time": "2026-12-04T00:00:00Z", "time_quality": "minute",
		"recorded_at": "2026-12-04T00:00:00Z", "kind": "action", "operation": "run", "action": "test", "outcome": "success",
		"basis": "reported", "imported": map[string]any{"from": "test"}, "signatures": []any{}} {
		op[k] = v
	}
	if err := record.Seal(op); err != nil {
		t.Fatal(err)
	}
	if _, err := record.Write(repo, []entry.Entry{op}); err != nil {
		t.Fatal(err)
	}
	got, err := Run(src, repo, false)
	if err != nil || len(got) != 2 {
		t.Fatalf("record run: %d %v", len(got), err)
	}
	p, _ := record.Path(entries[2])
	if _, err := os.Stat(filepath.Join(repo, p)); err != nil {
		t.Fatal("not written in the record layout:", err)
	}
	if _, err := os.Stat(filepath.Join(repo, entry.RepoPath(entries[2]))); !os.IsNotExist(err) {
		t.Fatal("written in the plain layout too")
	}
	all, err := record.Load(repo)
	if err != nil || len(all) != 4 || len(record.Verify(all, false)) != 0 {
		t.Fatal(len(all), err, record.Verify(all, false))
	}
}
