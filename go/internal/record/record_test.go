package record

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
)

var signers = map[byte]*signing.Signer{}

func testSigner(t *testing.T, seed byte) *signing.Signer {
	t.Helper()
	if sg := signers[seed]; sg != nil {
		return sg
	}
	slh, err := signing.NewSLHKey()
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256([]byte{seed})
	sg, err := signing.NewSigner(s[:], slh)
	if err != nil {
		t.Fatal(err)
	}
	signers[seed] = sg
	return sg
}

func keyList(sg *signing.Signer) []any {
	var keys []any
	for _, k := range sg.PublicKeys() {
		keys = append(keys, map[string]any{"alg": k.Alg, "public_key": k.PublicKey})
	}
	return keys
}

var base = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

func at(min int) string { return entry.FormatTime(base.Add(time.Duration(min) * time.Minute)) }

// company builds a signed company chain: attestation, intent, result.
func company(t *testing.T, sg *signing.Signer) []entry.Entry {
	t.Helper()
	keys := keyList(sg)
	bound, _ := jcs.Hash(keys)
	input := map[string]any{"question": "q"}
	ref, _ := jcs.Hash(input)
	specs := []entry.Entry{
		{"kind": "attestation", "operation": "attest", "role": "service", "outcome": "success",
			"evidence": map[string]any{"signing_keys": keys, "quote_report_data": bound}},
		{"kind": "intent", "operation": "decide", "role": "director", "outcome": "pending", "input": input, "reference": ref},
		{"kind": "result", "operation": "decide", "role": "director", "outcome": "success",
			"refers_to": map[string]any{"seq": 1.0, "relation": "completes"}},
	}
	var out []entry.Entry
	var prev any
	for i, s := range specs {
		e := entry.Entry{}
		for _, f := range entry.Fields {
			e[f] = nil
		}
		for k, v := range s {
			e[k] = v
		}
		e["schema"], e["seq"], e["prev_entry_sha256"] = entry.Schema, float64(i), prev
		e["time"], e["recorded_at"], e["action"] = at(i*10), at(i*10), "Director call"
		if err := entry.Seal(e, sg); err != nil {
			t.Fatal(err)
		}
		prev = e["entry_sha256"]
		out = append(out, e)
	}
	return out
}

// op is one operator entry; sealed and signed by opChain.
type op struct {
	fields entry.Entry
	sign   *signing.Signer // nil: unsigned
}

func opEntry(name string, seq int, prev any, f entry.Entry) entry.Entry {
	e := entry.Entry{}
	for _, k := range OperatorFields {
		e[k] = nil
	}
	e["schema"], e["writer"], e["operator"] = OperatorSchema, OperatorPrefix+name, name
	e["seq"], e["prev_entry_sha256"] = float64(seq), prev
	e["type"], e["time_quality"], e["kind"], e["operation"], e["outcome"], e["basis"] =
		TypeOperatorAct, "exact", "action", "run", "success", "observed"
	e["action"], e["system"], e["via"] = "did a thing", "test", "test"
	for k, v := range f {
		e[k] = v
	}
	return e
}

func opChain(t *testing.T, name string, ops []op) []entry.Entry {
	t.Helper()
	var out []entry.Entry
	var prev any
	for i, o := range ops {
		e := opEntry(name, i, prev, o.fields)
		for k, v := range o.fields { // fields may refer to earlier entries through placeholders
			if s, ok := v.(func([]entry.Entry) any); ok {
				e[k] = s(out)
			}
		}
		if err := Seal(e); err != nil {
			t.Fatal(err)
		}
		if o.sign != nil {
			sign(t, e, o.sign)
		}
		prev = e["entry_sha256"]
		out = append(out, e)
	}
	return out
}

func sign(t *testing.T, e entry.Entry, sg *signing.Signer) {
	t.Helper()
	ss, err := sg.SignNS(signing.OperatorNamespace, entry.Str(e["entry_sha256"]))
	if err != nil {
		t.Fatal(err)
	}
	var list []any
	for _, s := range ss {
		list = append(list, map[string]any{"alg": s.Alg, "public_key": s.PublicKey, "sig": s.Sig})
	}
	e["signatures"] = list
}

func reg(change, name string, sg *signing.Signer) map[string]any {
	keys := []any{}
	if sg != nil {
		keys = keyList(sg)
	}
	return map[string]any{"registry": map[string]any{"change": change, "operator": name, "keys": keys}}
}

func covers(seq int) func([]entry.Entry) any {
	return func(prev []entry.Entry) any {
		return map[string]any{"covers": map[string]any{"seq": float64(seq), "entry_sha256": prev[seq]["entry_sha256"]}}
	}
}

// good is a record with both writers: two imported reports covered by an attestation, a
// self-signed registry entry, and an act referring to a company entry.
func good(t *testing.T) ([]entry.Entry, *signing.Signer) {
	rachel := testSigner(t, 2)
	imported := map[string]any{"from": "operator-log", "original_seq": 0.0, "original_sha256": "ab"}
	ops := []op{
		{fields: entry.Entry{"type": TypeOperatorReport, "time_quality": "estimated", "time": "2026-12-02T13:34:00-05:00",
			"recorded_at": at(1), "imported": imported}},
		{fields: entry.Entry{"type": TypeOperatorReport, "time_quality": "minute", "time": "2026-12-02T13:39:00-05:00",
			"recorded_at": at(1), "imported": imported}},
		{fields: entry.Entry{"kind": "decision", "operation": "create", "system": RegistrySystem, "time": at(2),
			"recorded_at": at(2), "evidence": reg("add", "rachel", rachel)}, sign: rachel},
		{fields: entry.Entry{"kind": "attestation", "operation": "attest", "time": at(3), "recorded_at": at(3),
			"evidence": covers(1)}, sign: rachel},
		{fields: entry.Entry{"time": at(25), "recorded_at": at(25),
			"refers_to": map[string]any{"writer": Company, "seq": 1.0, "relation": "completes"}}, sign: rachel},
	}
	all := append(company(t, testSigner(t, 1)), opChain(t, "rachel", ops)...)
	SortTimeline(all)
	return all, rachel
}

func expect(t *testing.T, p []string, want string) {
	t.Helper()
	for _, s := range p {
		if strings.Contains(s, want) {
			return
		}
	}
	t.Fatalf("want a problem containing %q, got %v", want, p)
}

func TestGoodRecordVerifies(t *testing.T) {
	es, _ := good(t)
	if p := Verify(es, true); len(p) != 0 {
		t.Fatal(p)
	}
	if Writer(es[0]) != OperatorPrefix+"rachel" || Type(es[0]) != TypeOperatorReport {
		t.Fatal("the imported Dec 2 reports should come first in the timeline")
	}
}

func TestTamperedOperatorEntry(t *testing.T) {
	es, _ := good(t)
	for _, e := range es {
		if Writer(e) != Company && e["kind"] == "action" && e["imported"] == nil {
			e["action"] = "did something else"
		}
	}
	expect(t, Verify(es, false), "hash mismatch")
}

func TestUnsignedActRefused(t *testing.T) {
	es := opChain(t, "rachel", []op{{fields: entry.Entry{"time": at(1), "recorded_at": at(1)}}})
	if p := Verify(es, false); len(p) != 0 {
		t.Fatal("without -signatures an unsigned act is fine:", p)
	}
	expect(t, Verify(es, true), "unsigned, and not imported")
}

func TestImportNotYetCovered(t *testing.T) {
	es := opChain(t, "rachel", []op{{fields: entry.Entry{"type": TypeOperatorReport, "time": at(1), "recorded_at": at(1),
		"imported": map[string]any{"from": "sheet"}}}})
	expect(t, Verify(es, true), "not yet covered")
}

func TestCompanyNamespaceSignatureRejected(t *testing.T) {
	rachel := testSigner(t, 2)
	es := opChain(t, "rachel", []op{
		{fields: entry.Entry{"kind": "decision", "operation": "create", "system": RegistrySystem, "time": at(1),
			"recorded_at": at(1), "evidence": reg("add", "rachel", rachel)}, sign: rachel},
		{fields: entry.Entry{"time": at(2), "recorded_at": at(2)}},
	})
	ss, _ := rachel.Sign(entry.Str(es[1]["entry_sha256"])) // company namespace
	var list []any
	for _, s := range ss {
		list = append(list, map[string]any{"alg": s.Alg, "public_key": s.PublicKey, "sig": s.Sig})
	}
	es[1]["signatures"] = list
	expect(t, Verify(es, true), "signature invalid")
}

func TestUnregisteredKeyAndRevocation(t *testing.T) {
	rachel, other := testSigner(t, 2), testSigner(t, 3)
	es := opChain(t, "rachel", []op{
		{fields: entry.Entry{"kind": "decision", "operation": "create", "system": RegistrySystem, "time": at(1),
			"recorded_at": at(1), "evidence": reg("add", "rachel", rachel)}, sign: rachel},
		{fields: entry.Entry{"time": at(2), "recorded_at": at(2)}, sign: other},
		{fields: entry.Entry{"kind": "decision", "operation": "delete", "system": RegistrySystem, "time": at(3),
			"recorded_at": at(3), "evidence": reg("revoke", "rachel", nil)}, sign: rachel},
		{fields: entry.Entry{"time": at(4), "recorded_at": at(4)}, sign: rachel},
	})
	p := Verify(es, true)
	expect(t, p, "operator/rachel seq 1: ssh-ed25519 key not registered")
	expect(t, p, "operator/rachel seq 3: operator has no registered key")
}

func TestSecondOperatorAddedByFirst(t *testing.T) {
	rachel, astra := testSigner(t, 2), testSigner(t, 3)
	es := opChain(t, "rachel", []op{
		{fields: entry.Entry{"kind": "decision", "operation": "create", "system": RegistrySystem, "time": at(1),
			"recorded_at": at(1), "evidence": reg("add", "rachel", rachel)}, sign: rachel},
		{fields: entry.Entry{"kind": "decision", "operation": "create", "system": RegistrySystem, "time": at(2),
			"recorded_at": at(2), "evidence": reg("add", "astra", astra)}, sign: rachel},
	})
	es = append(es, opChain(t, "astra", []op{{fields: entry.Entry{"time": at(3), "recorded_at": at(3)}, sign: astra}})...)
	if p := Verify(es, true); len(p) != 0 {
		t.Fatal(p)
	}
	// astra cannot add herself before rachel does
	selfAdd := opChain(t, "astra", []op{{fields: entry.Entry{"kind": "decision", "operation": "create",
		"system": RegistrySystem, "time": at(5), "recorded_at": at(5), "evidence": reg("add", "astra", astra)}, sign: astra}})
	expect(t, Verify(append(es[:1:1], selfAdd...), true), "registry change not applied")
}

func TestBadCrossWriterRef(t *testing.T) {
	es := opChain(t, "rachel", []op{{fields: entry.Entry{"time": at(1), "recorded_at": at(1),
		"refers_to": map[string]any{"writer": Company, "seq": 9.0, "relation": "corrects"}}}})
	expect(t, Verify(es, false), "bad refers_to")
}

func TestWriteLoadRoundTrip(t *testing.T) {
	es, _ := good(t)
	dir := t.TempDir()
	n, err := Write(dir, es)
	if err != nil || n != len(es) {
		t.Fatal(n, err)
	}
	if n, err := Write(dir, es); err != nil || n != 0 {
		t.Fatal("rewriting the same entries should add nothing:", n, err)
	}
	if !IsRecord(dir) {
		t.Fatal("record.json missing")
	}
	back, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if p := Verify(back, true); len(p) != 0 || len(back) != len(es) {
		t.Fatal(len(back), p)
	}
	rel, _ := Path(es[0])
	if want := filepath.Join("entries", "2026", "12", "02", "183400-operator-rachel-000000-"); !strings.HasPrefix(rel, want) {
		t.Fatalf("path %s, want prefix %s", rel, want)
	}
	if err := os.WriteFile(filepath.Join(dir, rel), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Write(dir, es[:1]); err == nil {
		t.Fatal("a file with different bytes at an entry's path must be refused")
	}
}

func TestEntityCapacityChecked(t *testing.T) {
	at := entry.Entry{"time": "2026-12-11T06:00:00Z", "recorded_at": "2026-12-11T06:00:00Z"}
	with := func(f entry.Entry) entry.Entry {
		for k, v := range at {
			f[k] = v
		}
		return f
	}
	good := opEntry("rachel", 0, nil, with(entry.Entry{"entity": []any{"word"}, "capacity": "manager"}))
	if p := checkOperatorFields(OperatorPrefix+"rachel", good); len(p) != 0 {
		t.Fatal(p)
	}
	old := opEntry("rachel", 0, nil, with(entry.Entry{}))
	delete(old, "entity")
	delete(old, "capacity")
	if p := checkOperatorFields(OperatorPrefix+"rachel", old); len(p) != 0 {
		t.Fatal("entries sealed before the fields existed must still pass:", p)
	}
	for _, f := range []entry.Entry{
		{"entity": "word"},
		{"entity": []any{}},
		{"entity": []any{"acme"}},
		{"entity": []any{"word", "word"}},
		{"capacity": ""},
		{"capacity": 3.0},
	} {
		if p := checkOperatorFields(OperatorPrefix+"rachel", opEntry("rachel", 0, nil, with(f))); len(p) == 0 {
			t.Errorf("%v should fail", f)
		}
	}
}

func TestRegistryPinAndInvalidTime(t *testing.T) {
	es, _ := good(t)
	for _, e := range es {
		if _, _, _, ok := RegistryChange(e); ok {
			if !MatchesRoot(es, entry.Str(e["entry_sha256"])) || MatchesRoot(es, strings.Repeat("0", 64)) {
				t.Fatal("unbound registry")
			}
			e["recorded_at"] = "bad"
			if SignedByOperator(es, e) || len(Verify(es, true)) == 0 {
				t.Fatal("invalid registry accepted")
			}
			return
		}
	}
	t.Fatal("no root")
}
