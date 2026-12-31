package inspectcmd

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
)

func TestSuccessor(t *testing.T) {
	type doc = entry.Entry
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	enc := func(v any) []byte { b, err := jcs.Marshal(v); must(err); return b }
	hash := func(v any) string { return e.SHA(enc(v)) }
	write := func(path string, b []byte) { must(os.WriteFile(path, b, 0600)) }
	read := func(path string) []byte { b, err := os.ReadFile(path); must(err); return b }
	now := time.Now().UTC().Truncate(time.Second)
	generate := func(name string) ed25519.PrivateKey {
		pub, k, err := ed25519.GenerateKey(nil)
		must(err)
		t.Setenv(name, signing.PublicKeyLine(pub, ""))
		return k
	}
	creator, witness := generate("OFFICE_CREATOR_KEY"), generate("OFFICE_WITNESS_KEY")
	signer := func(seed byte) *signing.Signer {
		slh, err := signing.NewSLHKey()
		must(err)
		w, err := signing.NewSigner(bytes.Repeat([]byte{seed}, 32), slh)
		must(err)
		return w
	}
	dir := t.TempDir()
	standby, active, proof := filepath.Join(dir, "standby"), filepath.Join(dir, "active"), filepath.Join(dir, "proof")
	must(os.Mkdir(standby, 0700))
	sign := func(ns string, v any) {
		token := func(k ed25519.PrivateKey) string { return signing.SSHSign(k, ns, enc(v)) }
		write(proof, enc(doc{"Body": v, "Creator": token(creator), "Witness": token(witness)}))
	}
	p := successorPlan{Source: "east", Target: "west", Fence: hash("fence"), Lease: hash("lease"), Epoch: 8,
		Image: hash("image"), Compose: hash("recipe"), Version: strings.Repeat("a", 40), Merge: strings.Repeat("b", 40), Build: 11}
	t.Setenv("OFFICE_CURRENT_FENCE", p.Fence)
	makeFirm := func(company string, seed byte) (successorIdentity, startupReview) {
		past, future := signer(seed), signer(seed+1)
		src, dst, installed := filepath.Join(dir, company), filepath.Join(standby, company), filepath.Join(active, company)
		must(os.Mkdir(src, 0700))
		must(os.MkdirAll(installed, 0700))
		var log []byte
		var head any
		appendRow := func(seq int, signer *signing.Signer, fields doc) {
			row := doc{}
			for _, k := range entry.Fields {
				row[k] = nil
			}
			for k, v := range (doc{"schema": entry.Schema, "seq": seq, "prev_entry_sha256": head, "role": "service",
				"time": entry.FormatTime(now), "recorded_at": entry.FormatTime(now)}) {
				row[k] = v
			}
			for k, v := range fields {
				row[k] = v
			}
			must(entry.Seal(row, signer))
			head = row["entry_sha256"]
			log = append(append(log, enc(row)...), '\n')
		}
		boot := func(s *signing.Signer, app doc) doc {
			keys := s.PublicKeys()
			return doc{"kind": "attestation", "action": "service identity", "system": "company log", "operation": "attest", "outcome": "success", "via": "dstack",
				"service":  doc{"version": p.Version, "app_id": app["app_id"], "compose_hash": app["compose_hash"]},
				"evidence": doc{"signing_keys": keys, "app": app, "quote": "synthetic-" + company, "quote_format": "dstack.attest.v1", "quote_report_data": hash(keys)}}
		}
		app := doc{"app_id": company, "compose_hash": "measured", "in_tee": true}
		appendRow(0, past, boot(past, app))
		id := hash("job-" + company)
		input := doc{"company": company, "id": id, "amount": 24}
		appendRow(1, past, doc{"system": "operations", "action": "reserve", "kind": "intent", "operation": "run", "outcome": "pending",
			"input": input, "reference": hash(input), "evidence": doc{"expires": now.Unix() + 60}})
		ops := register{Principal: company, Head: head.(string), Next: 2, Revoked: true, Rechecked: true, Charter: hash(company), Grants: hash(1), Assets: hash(2),
			Holds: hash(3), Obligations: hash(4), Adoption: hash(5), Pending: []heldWork{{id, "held", head.(string)}}}
		write(filepath.Join(src, "entries.jsonl"), log)
		write(filepath.Join(src, "head.json"), enc(doc{"entries": 2, "sha256": head}))
		write(filepath.Join(src, "operations.json"), enc(ops))
		inv, err := run([]string{"inventory", src}, now)
		must(err)
		identity, err := age.GenerateHybridIdentity()
		must(err)
		keyfile := filepath.Join(dir, company+".key")
		write(keyfile, []byte(identity.String()))
		t.Setenv("OFFICE_RECOVERY_IDENTITY", keyfile)
		a := permit{Company: company, Source: p.Source, Target: p.Target, Fence: p.Fence, Epoch: p.Epoch, Manifest: inv.(inventory).Manifest,
			Recipient: identity.Recipient().String(), Model: hash("model"), Charter: ops.Charter, Issued: now.Unix(), Until: now.Unix() + 600}
		sealed := filepath.Join(dir, company+".age")
		for _, cmd := range [][]string{{"pack", src, sealed, proof}, {"standby", sealed, dst, proof}} {
			a.Action = cmd[0]
			sign("coeternal-office-continuity-v1", a)
			_, err = run(cmd, now)
			must(err)
		}
		appendRow(2, future, boot(future, app))
		write(filepath.Join(installed, "entries.jsonl"), log)
		write(filepath.Join(installed, "head.json"), enc(doc{"entries": 3, "sha256": head}))
		write(filepath.Join(installed, "operations.json"), read(filepath.Join(dst, "operations.json")))
		return successorIdentity{a.Manifest, a.Recipient, a.Charter, a.Model, hash(app), hash(future.PublicKeys())}, startupReview{head.(string), hash("review-" + company)}
	}
	b := observation{OneWriter: true, CredentialsVerified: true, PendingHeld: true, VerifiedAt: now.Unix(), Until: now.Unix() + 120,
		Deploy: &deployment{Run: 12, Repository: "Coeternal-LLC/director-office", Workflow: ".github/workflows/ship.yml", Head: p.Merge,
			Branch: "main", Job: "deploy", Conclusion: "success", Steps: []struct{ Name, Conclusion string }{
				{"Register compose hash on-chain and update the CVM", "success"}, {"Health check", "success"}}}}
	p.Creator, b.Creator = makeFirm("creator", 1)
	p.Spirit, b.Spirit = makeFirm("spirit", 3)
	b.Plan = p
	t.Setenv("OFFICE_SUCCESSOR_PLAN", hash(p))
	check := func(now time.Time) (any, error) { return run([]string{"successor", standby, active, proof}, now) }
	sign(successorNS, b)
	v, err := check(now)
	must(err)
	if out := v.(doc); out["execution"] != false || out["successor_verified"] != true || out["pending"] != "held" || out["spirit"] != b.Spirit.Head || out["creator"] != b.Creator.Head {
		t.Fatal("unexpected result")
	}
	fail := func(reason string) {
		t.Helper()
		if _, err := check(now); err == nil {
			t.Fatalf("accepted %s", reason)
		}
	}
	if _, err := check(now.Add(120 * time.Second)); err == nil {
		t.Fatal("expired")
	}
	relocation := b
	relocation.Plan.Build, relocation.Plan.Merge, relocation.Deploy = 0, "", nil
	t.Setenv("OFFICE_SUCCESSOR_PLAN", hash(relocation.Plan))
	sign(successorNS, relocation)
	v, err = check(now)
	must(err)
	if v.(doc)["deploy_observed"] != false {
		t.Fatal("claimed deployment on relocation")
	}
	t.Setenv("OFFICE_SUCCESSOR_PLAN", hash(p))
	stale := b
	stale.VerifiedAt += 190
	stale.Until += 190
	sign(successorNS, stale)
	if _, err := check(now.Add(190 * time.Second)); err == nil {
		t.Fatal("stale signed boot")
	}
	for label, mutate := range map[string]func(*observation){
		"no deployment evidence": func(x *observation) { x.Deploy = nil },
		"foreign head":           func(x *observation) { x.Spirit.Head = x.Creator.Head },
		"foreign release":        func(x *observation) { x.Plan.Image = hash("elsewhere") },
		"wrong merge":            func(x *observation) { x.Deploy.Head = p.Version },
		"reused quote":           func(x *observation) { x.Spirit.QuoteReview = x.Creator.QuoteReview },
		"future witness":         func(x *observation) { x.VerifiedAt++ },
		"skipped health":         func(x *observation) { x.Deploy.Steps = x.Deploy.Steps[:1] },
		"no stop":                func(x *observation) { x.OneWriter = false },
	} {
		x := b
		deploy := *b.Deploy
		x.Deploy = &deploy
		mutate(&x)
		sign(successorNS, x)
		fail(label)
	}
	sign("coeternal-office-continuity-v1", b)
	fail("wrong signature domain")
	sign(successorNS, b)
	t.Setenv("OFFICE_CURRENT_FENCE", hash("replaced"))
	fail("old fence")
	t.Setenv("OFFICE_CURRENT_FENCE", p.Fence)
	ops := filepath.Join(active, "creator", "operations.json")
	log := filepath.Join(active, "spirit", "entries.jsonl")
	for path, replacement := range map[string][]byte{ops: []byte("{}"), log: append(read(log), '\n'), filepath.Join(standby, "creator.standby"): read(filepath.Join(standby, "spirit.standby"))} {
		saved := read(path)
		write(path, replacement)
		fail(path)
		write(path, saved)
	}
	must(os.Chmod(ops, 0644))
	fail("readable register")
	must(os.Chmod(ops, 0600))
	var r register
	must(e.Decode(read(ops), &r))
	rows, err := entry.ReadJSONL(bytes.NewReader(read(filepath.Join(standby, "creator", "entries.jsonl"))))
	must(err)
	old := inventory{Head: r.Head, Entries: r.Next}
	r.Pending = []heldWork{}
	if retained(enc(r), "creator", r.Charter, old, rows) {
		t.Fatal("missing reservation")
	}
	// Reusing a historical key with another SSH comment is still reuse.
	current, err := entry.ReadJSONL(bytes.NewReader(read(log)))
	must(err)
	oldPub := current[0]["signatures"].([]any)[0].(doc)["public_key"].(string) + " new-label"
	current[2]["signatures"].([]any)[0].(doc)["public_key"] = oldPub
	current[2]["evidence"].(doc)["signing_keys"].([]any)[0].(doc)["public_key"] = oldPub
	if distinctWriters(current, "spirit", map[string]string{}) {
		t.Fatal("old writer")
	}
}
