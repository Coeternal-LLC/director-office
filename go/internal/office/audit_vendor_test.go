package office

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
)

func TestVendorCollectionSeparatesGitHubGaps(t *testing.T) {
	const org = "organization audit unavailable or first page only"
	const secret = "private-provider-detail"
	row := func(seq int, src, outcome, status string, issues ...any) entry.Entry {
		sum := map[string]any{}
		if status != "" {
			sum["org_audit_log"] = status
		}
		ev := map[string]any{"summary": sum}
		if issues != nil {
			ev["issues"] = issues
		}
		return entry.Entry{"seq": float64(seq), "kind": "attestation", "action": CollectPrefix + src, "outcome": outcome, "evidence": ev}
	}
	current := []any{}
	unspecified := row(1, "github", "success", "", current...)
	complete := row(2, "github", "success", "HTTP 200", current...)
	if c := vendorCollection([]entry.Entry{unspecified, complete}); !c.Passed || !reflect.DeepEqual(c.Detail["github_org_audit_unspecified"], []any{1}) {
		t.Fatal(c)
	}
	rows := []entry.Entry{
		row(3, "github", "unknown", "HTTP 403", org),
		row(4, "github", "unknown", "HTTP 200", org), // full first page
		row(5, "github", "unknown", "unavailable", secret, org),
		row(6, "github", "failure", "HTTP 404", org),
		row(7, "github", "success", "HTTP 404"), // legacy outcome
		row(8, "github", "success", "HTTP 200"), // legacy, page size unverified
		row(9, "github", "unknown", "HTTP 200", secret),
		row(10, "phala", "unknown", "", org),
		row(11, secret, "failure", ""),
		{"seq": 12.0, "kind": "attestation", "action": CollectPrefix + "github", "outcome": "success"},
		row(13, "github", "unknown", ""),
	}
	c := vendorCollection(rows)
	if c.Passed || c.Detail["failed"] != 11 || !reflect.DeepEqual(c.Seqs, []int{3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13}) ||
		!reflect.DeepEqual(c.Detail["github_org_audit_gaps"], []any{3, 4, 5, 6, 7, 8}) ||
		!reflect.DeepEqual(c.Detail["github_org_audit_unspecified"], []any{12, 13}) ||
		!reflect.DeepEqual(c.Detail["other_failures"], []any{5, 6, 9, 10, 11, 12, 13}) {
		t.Fatal(c)
	}
	if b, err := json.Marshal(c); err != nil || strings.Contains(string(b), secret) || strings.Contains(string(b), org) {
		t.Fatal("provider text in audit")
	}
}
