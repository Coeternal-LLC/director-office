package directorbrowser

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

func TestDecisionSnapshotNeedsCurrentPermissionAndExactReceipt(t *testing.T) {
	id := strings.Repeat("d", 64)
	r := publication{"id": id, "alias": "catalog", "document_sha256": id, "expires": time.Now().Unix() + 120, "excerpt": "retail"}
	h, _ := jcs.Hash(r)
	rows := []entry.Entry{
		{"system": "operations", "role": "service", "kind": "intent", "action": "reserve", "input": publication{"id": id, "company": "spirit", "capability": "6.7", "operation": "observe-public"}},
		{"system": "operations", "role": "service", "kind": "result", "action": "outcome", "outcome": "success", "refers_to": publication{"seq": float64(0), "relation": "completes"}, "output": publication{"id": id, "receipt_sha256": h}},
		{"kind": "intent", "seq": float64(2), "entry_sha256": id, "outcome": "pending", "role": "director", "operation": "decide", "action": "Director call"}}
	allow := true
	s := Snapshot{Path: filepath.Join(t.TempDir(), "pages"), Permitted: func() bool { return allow }}
	write := func() {
		b, _ := jcs.Marshal([]publication{r})
		if err := os.WriteFile(s.Path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	if len(s.Pages(rows, 2)) != 1 {
		t.Fatal("missing approved page")
	}
	allow = false
	if len(s.Pages(rows, 2)) != 0 {
		t.Fatal("withdrawn")
	}
	allow = true
	rows[2]["operation"] = "share"
	if len(s.Pages(rows, 2)) != 0 {
		t.Fatal("chat")
	}
	rows[2]["operation"] = "decide"
	r["excerpt"] = "leak"
	write()
	if len(s.Pages(rows, 2)) != 0 {
		t.Fatal("forged")
	}
}
