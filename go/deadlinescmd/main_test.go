package deadlinescmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

func TestSchedule(t *testing.T) {
	dir := t.TempDir()
	seed := filepath.Join(dir, "seed")
	log := filepath.Join(dir, "log")
	raw := []byte(`{"obligations":[{"id":"spirit-renewal","entity":"spirit","title":"Supplier renewal","owner":"manager","due":"2027-01-31","source":"Mock supplier schedule","proof":"Supplier receipt"}]}`)
	if err := os.WriteFile(seed, raw, 0600); err != nil {
		t.Fatal(err)
	}
	obj, err := jcs.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := jcs.Hash(obj)
	if err != nil {
		t.Fatal(err)
	}
	for day, want := range map[string]string{"2026-12-31": "upcoming", "2027-01-01": "due soon", "2027-02-01": "overdue"} {
		var out bytes.Buffer
		if err := run([]string{seed, day}, &out); err != nil {
			t.Fatal(err)
		}
		var report struct {
			Obligations []struct{ Status string }
			Seed        string `json:"seed_hash"`
		}
		if err := json.Unmarshal(out.Bytes(), &report); err != nil || report.Seed != hash || len(report.Obligations) != 1 || report.Obligations[0].Status != want {
			t.Fatalf("unexpected preview %s", out.String())
		}
	}
	for _, bad := range []string{"", "{}\n", "not JSON", "{\"seq\":0,\"seq\":1}\n"} {
		if err := os.WriteFile(log, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := run([]string{seed, "2027-01-31", log}, &out); err == nil || out.Len() != 0 {
			t.Fatal("accepted invalid signed history")
		}
	}
}
