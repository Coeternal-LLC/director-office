package leaks

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScan(t *testing.T) {
	allow := Allow{Addresses: map[string]bool{"0x036cbd53842c5426634e7929541ec2318f3dcf7e": true}, Emails: map[string]bool{}}
	clean := map[string]any{
		"amount": "0.000000000000012345 ETH", "tx": "0x" + strings.Repeat("ab", 32), "tool_call_id": "tool_0_7564211223344556677",
		"quote": "c81000a3b4c5d6e7f81234567890123456abc", "token": "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
		"to": map[string]any{"withheld": "private", "commitment": "ab12"}, "time": "2026-12-05T10:00:00.000+00:00",
	}
	if f := Scan("e", clean, allow); len(f) != 0 {
		t.Fatalf("false alarms: %v", f)
	}
	dirty := map[string]any{
		"a": "order email coeternal@rachelshu.com", "b": "topped up with the prepaid Visa ending 0332",
		"c": "card 4111111111111111", "d": "Spark 166300", "e": "see https://claude.ai/code/session_013fPYCT",
		"f": "https://docs.google.com/spreadsheets/d/1tDy", "g": "from 0x5c773c5Ec1466a2223FC11ec2C277F731839d4de",
	}
	f := Scan("e", dirty, allow)
	got := map[string]bool{}
	for _, x := range f {
		got[x.What] = true
		if strings.Contains(x.Text, "rachelshu") || strings.Contains(x.Text, "4111111111111111") {
			t.Fatal("a finding must not repeat what it found:", x)
		}
	}
	for _, want := range []string{"email address", "card digits", "card or account number", "private mailbox reference",
		"Claude session or chat link", "Google Drive or Docs link", "address that is not the company's"} {
		if !got[want] {
			t.Errorf("missed %s: %v", want, f)
		}
	}
}

func TestScanRepoAllowsAttestedAccountsAndSkipsPrivate(t *testing.T) {
	repo := t.TempDir()
	write := func(p, s string) {
		os.MkdirAll(filepath.Dir(filepath.Join(repo, p)), 0o755)
		os.WriteFile(filepath.Join(repo, p), []byte(s), 0o644)
	}
	write("entries/2026/12/05/000000-aa.json", `{"entry_sha256":"aa","kind":"attestation","evidence":{"accounts":[{"address":"0x72E5000000000000000000000000000000005CB6"}]}}`)
	write("entries/2026/12/05/000001-bb.json", `{"entry_sha256":"bb","kind":"result","output":{"from":"0x72e5000000000000000000000000000000005cb6"}}`)
	write("private/company/000001.age", "contains ada@example.com but is encrypted in real life")
	write("observations/mirror/2026-12-05.jsonl", `{"observation":{"office":{"url":"https://x"}},"github_oidc_token":"eyJ.x.y"}`+"\n")
	f, err := ScanRepo(repo)
	if err != nil || len(f) != 0 {
		t.Fatal(f, err)
	}
	write("public-allowlist.json", `{"addresses":[],"emails":[]}`)
	write("entries/2026/12/05/000002-cc.json", `{"entry_sha256":"cc","kind":"result","output":{"note":"mail bob@example.com"}}`)
	if f, _ := ScanRepo(repo); len(f) != 1 || !strings.HasPrefix(f[0].Where, "entries/2026/12/05/000002-cc.json") {
		t.Fatal(f)
	}
}

func TestShopAddressesArePublicByDecision(t *testing.T) {
	allow := Allow{Addresses: map[string]bool{}, Emails: map[string]bool{}}
	shop := map[string]any{"schema": "coeternal.company.entry/v1", "action": "shop order",
		"output": map[string]any{"certificate": map[string]any{"holder": "0x5c773c5Ec1466a2223FC11ec2C277F731839d4de",
			"note": "ship to ada@example.com"}}}
	f := Scan("e", shop, allow)
	if len(f) != 1 || f[0].What != "email address" {
		t.Fatalf("buyer wallets are public in shop entries, everything else is still checked: %v", f)
	}
	other := map[string]any{"schema": "coeternal.company.entry/v1", "action": "manager tool: transfer",
		"output": map[string]any{"to": "0x5c773c5Ec1466a2223FC11ec2C277F731839d4de"}}
	if f := Scan("e", other, allow); len(f) != 1 {
		t.Fatalf("outside the shop's entries, unknown addresses are still flagged: %v", f)
	}
}

func TestJSONTextReadsAsWhatItSays(t *testing.T) {
	allow := Allow{Addresses: map[string]bool{}}
	for _, s := range []string{
		`{"content":"hello\n@example.com"}`,           // a line break, then a handle
		`{"a":"{\"b\":\"import x\\n@app.route()\"}"}`, // Python, JSON twice over
		`a\qb`, `\`,
	} {
		if f := Scan("e", s, allow); len(f) != 0 {
			t.Errorf("%s: %v", s, f)
		}
	}
	for _, s := range []string{
		`{"content":"hello\nme@example.com"}`,
		`me\u0040example.com`,
		`{"a":"{\"b\":\"x\\nme@example.com\"}"}`,
		`{"content":"card\n4242424242424242"}`,
		`C:\mail\bob@example.com`,
	} {
		if f := Scan("e", s, allow); len(f) != 1 {
			t.Errorf("%s: %v", s, f)
		}
	}
}

func TestRedactLeavesNothingToFind(t *testing.T) {
	allow := Allow{Addresses: map[string]bool{}, Emails: map[string]bool{"us@example.com": true}}
	for in, want := range map[string]string{
		"mail ada@example.com or us@example.com":            "us@example.com",
		`{"command":"x\nada@example.com\ny"}`:               "command",
		`{"cut":"x\nada@example.com`:                        "withheld",
		`me\u0040example.com`:                               "withheld",
		"to 0x5c773c5Ec1466a2223FC11ec2C277F731839d4de now": "to ",
		"card 4242424242424242 ok":                          "ok",
	} {
		out := Redact(map[string]any{"v": in}, allow)
		if f := Scan("e", out, allow); len(f) != 0 {
			t.Errorf("%s: still found %v", in, f)
		}
		if got := out.(map[string]any)["v"].(string); !strings.Contains(got, want) {
			t.Errorf("%s: %q lost %q", in, got, want)
		}
	}
	var v map[string]any
	if err := json.Unmarshal([]byte(Redact(`{"command":"a\nada@example.com"}`, allow).(string)), &v); err != nil {
		t.Error("redacted JSON no longer parses", err)
	}
}

func TestMarkerMustNotHideOtherFields(t *testing.T) {
	bad := map[string]any{"withheld": "private", "commitment": "ab12", "also": "reader@example.test"}
	if len(Scan("", bad, Allow{})) == 0 || len(Scan("", Redact(bad, Allow{}), Allow{})) != 0 {
		t.Fatal("malformed private marker")
	}
}

func TestAdjacentAddresses(t *testing.T) {
	company := "0x" + strings.Repeat("a", 40)
	person := "0X" + strings.Repeat("b", 40)
	hash := company + strings.Repeat("1", 24)
	for _, separator := range []string{",", " ", "\n"} {
		a := Allow{Addresses: map[string]bool{company: true}}
		text := company + separator + person + separator + hash
		if got := Scan("entry", text, a); len(got) != 1 || got[0].Text != clip(person) {
			t.Fatalf("missed adjacent address for %q", separator)
		}
		out := Redact(text, a).(string)
		if strings.Contains(out, person) || !strings.Contains(out, company+separator) || !strings.Contains(out, hash) || len(Scan("entry", out, a)) != 0 {
			t.Fatal("incomplete or excessive redaction")
		}
		a.AllowText(text)
		if len(a.Addresses) != 2 || len(Scan("entry", text, a)) != 0 {
			t.Fatal("allowlist parsing differs from scanning")
		}
	}
}
