package mirror

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/Coeternal-LLC/director-office/internal/entry"
	"github.com/Coeternal-LLC/director-office/internal/jcs"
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
