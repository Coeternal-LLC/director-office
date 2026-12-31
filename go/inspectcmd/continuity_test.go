package inspectcmd

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/private"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
)

func TestOfflineStandbyAndSelectiveRecovery(t *testing.T) {
	type doc = map[string]any
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	enc := func(v any) []byte { b, err := jcs.Marshal(v); must(err); return b }
	now := time.Now().UTC()
	h := e.SHA([]byte("fixture"))
	dir := t.TempDir()
	src := filepath.Join(dir, "source")
	must(os.Mkdir(src, 0700))
	dst := filepath.Join(dir, "restored")
	cipher := filepath.Join(dir, "sealed")
	proof := filepath.Join(dir, "permit")
	identity, err := age.GenerateHybridIdentity()
	must(err)
	keyfile := filepath.Join(dir, "key")
	must(exclusive(keyfile, []byte(identity.String())))
	t.Setenv("OFFICE_RECOVERY_IDENTITY", keyfile)
	t.Setenv("OFFICE_CURRENT_FENCE", h)
	generate := func(name string) ed25519.PrivateKey {
		pub, k, err := ed25519.GenerateKey(nil)
		must(err)
		t.Setenv(name, signing.PublicKeyLine(pub, ""))
		return k
	}
	creator, witness := generate("OFFICE_CREATOR_KEY"), generate("OFFICE_WITNESS_KEY")
	slh, err := signing.NewSLHKey()
	must(err)
	writer, err := signing.NewSigner(make([]byte, 32), slh)
	must(err)
	row := doc{}
	for _, f := range entry.Fields {
		row[f] = nil
	}
	for k, v := range (doc{"schema": entry.Schema, "kind": "attestation", "action": "service identity", "system": "company log", "role": "service", "operation": "attest", "seq": 0.0, "time": entry.Now(), "recorded_at": entry.Now(), "outcome": "success", "evidence": doc{"signing_keys": writer.PublicKeys()}}) {
		row[k] = v
	}
	must(entry.Seal(row, writer))
	must(exclusive(filepath.Join(src, "entries.jsonl"), append(enc(row), '\n')))
	head := filepath.Join(src, "head.json")
	if _, err = run([]string{"inventory", src}, now); err == nil {
		t.Fatal("missing checkpoint")
	}
	must(exclusive(head, enc(doc{"entries": 1, "sha256": row["entry_sha256"]})))
	result, err := run([]string{"inventory", src}, now)
	must(err)
	p := permit{Company: "creator", Source: "source", Target: "destination", Manifest: result.(inventory).Manifest, Recipient: identity.Recipient().String(), Model: h, Charter: h, Fence: h, Epoch: 3, Issued: now.Unix(), Until: now.Unix() + 300}
	sign := func(op string) {
		p.Action = op
		token := func(k ed25519.PrivateKey) string { return signing.SSHSign(k, "coeternal-office-continuity-v1", enc(p)) }
		must(os.WriteFile(proof, enc(doc{"Body": p, "Creator": token(creator), "Witness": token(witness)}), 0600))
	}
	sign("pack")
	if _, err = transport("pack", src, cipher, proof, now.Add(time.Hour)); err == nil {
		t.Fatal("stale")
	}
	_, err = transport("pack", src, cipher, proof, now)
	must(err)
	if _, err = transport("standby", cipher, dst, proof, now); err == nil {
		t.Fatal("reused departure")
	}
	sign("standby")
	_, err = transport("standby", cipher, dst, proof, now)
	must(err)
	if _, err = transport("standby", cipher, dst, proof, now); err == nil {
		t.Fatal("overwrite")
	}
	must(os.Symlink(head, filepath.Join(src, "unexpected")))
	if _, err = snapshot(src); err == nil {
		t.Fatal("symlink")
	}
	record := doc{"test": "private"}
	digest := e.SHA(enc(record))
	sealed, err := private.Seal(doc{"schema": "office.archive/v1", "record": record, "company": "spirit", "digest": digest}, []age.Recipient{identity.Recipient()})
	must(err)
	must(os.WriteFile(cipher, sealed, 0600))
	out := filepath.Join(dir, "only-one")
	if _, err = recoverRecord("creator", digest, cipher, out); err == nil {
		t.Fatal("wrong principal")
	}
	_, err = recoverRecord("spirit", digest, cipher, out)
	must(err)
	got, err := os.ReadFile(out)
	must(err)
	if !bytes.Equal(got, enc(record)) {
		t.Fatal("extra disclosure")
	}
}
