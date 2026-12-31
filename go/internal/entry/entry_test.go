package entry

import (
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
)

// signers caches one signer per seed: SLH-DSA keys are slow to make.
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

// chain builds a small sealed log: an attestation naming the signer's keys, then an intent and
// its result.
func chain(t *testing.T, sg *signing.Signer) []Entry {
	t.Helper()
	var keys []any
	for _, k := range sg.PublicKeys() {
		keys = append(keys, map[string]any{"alg": k.Alg, "public_key": k.PublicKey})
	}
	bound, _ := jcs.Hash(keys)
	input := map[string]any{"question": "q"}
	ref, _ := jcs.Hash(input)
	body := map[string]any{"messages": []any{"hi"}}
	bodyHash, _ := jcs.Hash(body)
	specs := []Entry{
		{"kind": "attestation", "operation": "attest", "role": "service", "outcome": "success",
			"evidence": map[string]any{"signing_keys": keys, "quote_report_data": bound}},
		{"kind": "intent", "operation": "decide", "role": "director", "outcome": "pending", "input": input, "reference": ref},
		{"kind": "result", "operation": "decide", "role": "director", "outcome": "success",
			"refers_to": map[string]any{"seq": 1.0, "relation": "completes"}, "output": map[string]any{"content": "DECISION: yes"},
			"model_call": map[string]any{"request_body": body, "request_sha256": bodyHash}},
	}
	var out []Entry
	var prev any
	for i, s := range specs {
		e := Entry{}
		for _, f := range Fields {
			e[f] = nil
		}
		for k, v := range s {
			e[k] = v
		}
		e["schema"], e["seq"], e["prev_entry_sha256"] = Schema, float64(i), prev
		e["time"], e["recorded_at"], e["action"], e["system"] = Now(), Now(), "test", "test"
		if err := Seal(e, sg); err != nil {
			t.Fatal(err)
		}
		prev = e["entry_sha256"]
		out = append(out, e)
	}
	return out
}

// reseal recomputes an entry's hash and signatures and relinks the entries after it, so a test
// can change one entry and see only the check it means to trip.
func reseal(t *testing.T, log []Entry, from int, sg *signing.Signer) {
	t.Helper()
	for i := from; i < len(log); i++ {
		if i > 0 {
			log[i]["prev_entry_sha256"] = log[i-1]["entry_sha256"]
		}
		if err := Seal(log[i], sg); err != nil {
			t.Fatal(err)
		}
	}
}

func hasProblem(t *testing.T, log []Entry, sigs bool, want string) {
	t.Helper()
	p := VerifyChain(log, sigs)
	if !strings.Contains(strings.Join(p, "\n"), want) {
		t.Fatalf("want a problem containing %q, got %v", want, p)
	}
}

func TestValidChainPasses(t *testing.T) {
	sg := testSigner(t, 1)
	if p := VerifyChain(chain(t, sg), true); len(p) > 0 {
		t.Fatal(p)
	}
}

func TestTamperingIsCaught(t *testing.T) {
	sg := testSigner(t, 1)

	log := chain(t, sg)
	log[2]["output"] = map[string]any{"content": "DECISION: no"}
	hasProblem(t, log, false, "seq 2: hash mismatch")

	log = chain(t, sg)
	hasProblem(t, append(log[:1], log[2]), false, "broken chain")

	log = chain(t, sg)
	log[1]["input"] = map[string]any{"question": "something else"}
	reseal(t, log, 1, sg)
	hasProblem(t, log, true, "intent reference is not the hash of its input")

	log = chain(t, sg)
	log[2]["model_call"].(map[string]any)["request_body"] = map[string]any{"messages": []any{"bye"}}
	reseal(t, log, 2, sg)
	hasProblem(t, log, true, "model request hash mismatch")

	log = chain(t, sg)
	log[0]["evidence"].(map[string]any)["quote_report_data"] = "00"
	reseal(t, log, 0, sg)
	hasProblem(t, log, true, "quote report data does not bind")
}

func TestSignatureRules(t *testing.T) {
	sg := testSigner(t, 1)

	// Signed by a key the log never attested.
	log := chain(t, sg)
	reseal(t, log, 2, testSigner(t, 2))
	hasProblem(t, log, true, "key not attested")

	// Only one of the two algorithms.
	log = chain(t, sg)
	log[2]["signatures"] = log[2]["signatures"].([]any)[:1]
	hasProblem(t, log, true, "no valid")

	// Unsigned entries pass a check without signatures, and fail one with.
	log = chain(t, sg)
	reseal(t, log, 0, nil)
	if p := VerifyChain(log, false); len(p) > 0 {
		t.Fatal(p)
	}
	hasProblem(t, log, true, "no valid")
}

func TestFieldRules(t *testing.T) {
	sg := testSigner(t, 1)
	log := chain(t, sg)
	log[1]["surprise"] = true
	log[1]["kind"] = "rumour"
	reseal(t, log, 1, sg)
	hasProblem(t, log, false, "extra [surprise]")
	hasProblem(t, log, false, "kind=")

	log = chain(t, sg)
	log[2]["refers_to"] = map[string]any{"seq": 5.0, "relation": "completes"}
	reseal(t, log, 2, sg)
	hasProblem(t, log, false, "bad refers_to")
}

func TestBodyHashIgnoresSealFields(t *testing.T) {
	e := chain(t, testSigner(t, 1))[1]
	h1, _ := BodyHash(e)
	e["signatures"], e["entry_sha256"] = []any{"x"}, "y"
	if h2, _ := BodyHash(e); h1 != h2 {
		t.Fatal("seal fields changed the body hash")
	}
}

func TestStatus(t *testing.T) {
	st := Status(chain(t, testSigner(t, 1)))
	if st[1] != "completed by 2" || st[2] != "final" {
		t.Fatalf("intent status %v", st)
	}
}

func TestKeysOnlyFromCurrentAttestation(t *testing.T) {
	one, two := testSigner(t, 1), testSigner(t, 2)
	rows := chain(t, one)
	rows = append(rows, chain(t, two)[0])
	rows[3]["seq"] = 3.0
	reseal(t, rows, 1, two)
	hasProblem(t, rows, true, "key not attested")
	rows = chain(t, one)
	second := chain(t, two)
	second[0]["seq"] = 3.0
	second[1]["seq"] = 4.0
	rows = append(rows, second[:2]...)
	reseal(t, rows, 3, two)
	if problems := VerifyChain(rows, true); len(problems) > 0 {
		t.Fatal(problems)
	}
	reseal(t, rows, 4, one)
	hasProblem(t, rows, true, "key not attested")
}
