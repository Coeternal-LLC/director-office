package office

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/store"
)

// TestWriteSampleLog writes a small signed log for tools/crosscheck.py, which checks it with
// independent implementations (Python rfc8785, PQClean's SLH-DSA, OpenSSH). Runs only when
// CROSSCHECK_OUT names the output file.
func TestWriteSampleLog(t *testing.T) {
	out := os.Getenv("CROSSCHECK_OUT")
	if out == "" {
		t.Skip("CROSSCHECK_OUT not set")
	}
	s := newSigner(t, 3)
	o, path := newOffice(t, s)
	_, _, a := newAnchorOffice(t, "0xde0b6b3a7640000") // its fake chain and GitHub serve this office too
	o.Anchorer = a
	accounts := []any{a.Evidence()}
	bound, _ := jcs.Hash(map[string]any{"accounts": accounts, "signing_keys": s.PublicKeys()})
	if _, err := o.AttestStartup(map[string]any{"signing_keys": s.PublicKeys(), "accounts": accounts,
		"app": map[string]any{"app_id": "sample"}, "quote": nil, "quote_report_data": bound}); err != nil {
		t.Fatal(err)
	}
	// Values chosen to exercise canonicalization: number formats, escapes, key order by UTF-16.
	tricky := map[string]any{
		"numbers": []any{333333333.33333329, 1e30, 4.50, 2e-3, 1e-27, 1e21, 1e20, -0.0, 0.1, 9007199254740993.0, 5e-324},
		"string":  "€$\u000f\nA'B\"\\</script>\u2028\U0001F600",
		"\u20ac":  "Euro", "\r": "CR", "\ufb33": "Dalet", "1": "One", "\U0001F600": "Emoji", "\u0080": "Control", "ö": "o",
		"literals": []any{nil, true, false},
	}
	for _, q := range []string{"Retain the manager?", "Replace the manager?"} {
		if _, _, err := o.Decide("test", map[string]any{"question": q, "context": tricky}); err != nil {
			t.Fatal(err)
		}
	}
	o.Model.(*fakeModel).fail = true
	o.Decide("test", map[string]any{"question": "fails", "context": map[string]any{}})
	if _, _, why, err := o.Anchor(false); err != nil || why != "" {
		t.Fatalf("anchor: %v %q", err, why)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if abs, _ := filepath.Abs(out); abs != "" {
		out = abs
	}
	if err := os.WriteFile(out, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if st, _ := store.Open(filepath.Dir(path)); st.Len() != 9 {
		t.Fatalf("sample log has %d entries", st.Len())
	}
}
