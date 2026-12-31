package inspectcmd

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
)

func TestSettlementIndependentColdStartAndLostHandoff(t *testing.T) {
	type obj = map[string]any
	dir := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Chmod(dir, 0700))
	encode := func(v any) []byte { b, err := json.Marshal(v); must(err); return b }
	save := func(name string, b []byte) { must(os.WriteFile(filepath.Join(dir, name), b, 0600)) }
	sha := func(s string) string { return e.SHA([]byte(s)) }
	addr := func(i byte) string { var a [20]byte; a[0] = i; return eth.ChecksumAddress(a) }
	o := e.Office{Profile: e.Profile{Company: "creator", Project: "sample", Account: "recovery", Keys: map[string]string{}, Routes: map[string]json.RawMessage{}}}
	private := map[string]ed25519.PrivateKey{}
	for _, name := range []string{"holder", "review", "representative", "shutdown", "screening", "custodian", "observer", "recipient"} {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		must(err)
		o.Keys[name], private[name] = signing.PublicKeyLine(pub, name), key
	}
	c := obj{"office_head": sha("last office head"), "register": sha("external register"), "fence": sha("shutdown proof"), "no_pending": true, "prior": []obj{}}
	schedule := obj{"case": "estate", "instrument": sha("instrument"), "trigger": "other_company_final", "ground": sha("ground"), "record_access": sha("access"),
		"inventory": sha("inventory"), "priority_order": sha("priority"), "total_micro": 100, "recovery": c,
		"lines": []obj{{"id": "debt", "payee": "supplier", "priority": 1, "obligation": sha("debt"), "amount_micro": 100}},
		"base": obj{"rpc": "", "wallet": obj{"app_id": "", "compose_hash": "", "socket": "", "payer": addr(1), "gas": addr(2)}, "max_fee_wei": 300000,
			"payees": obj{"supplier": obj{"purpose": "debt", "address": addr(3), "terms": sha("terms"), "limit_micro": 100}}}}
	o.Routes["settlement"] = encode(schedule)
	policy := encode(o.Profile)
	o.Pin = e.SHA(policy)
	save("obligations.json", policy)
	save("journal.json", []byte("[]"))
	save("trading.stop", []byte("shutdown proof"))
	now := time.Now().Unix()
	p := obj{"payee": "supplier", "terms": sha("terms"), "invoice": sha("debt"), "screening": sha("screening"), "prior_check": sha("prior"), "amount_micro": 100,
		"gas": 100000, "gas_nonce": 1, "max_fee_per_gas": 2, "max_priority_fee": 1, "start": now - 10, "stop": now + 100}
	r := obj{"shutdown": obj{"trading": sha("shutdown proof"), "credentials": sha("credentials"), "vendors": sha("vendors"), "jobs": sha("jobs"), "transfers": sha("transfers"), "exit_roles": sha("exit")},
		"previous": o.Pin, "clearance": sha("clear"), "open_claims": false, "reserved_micro": 0, "in_transit": false, "paid": []obj{}, "next": p}
	sign := func(when int64, closing, omit bool) {
		q := e.Request{Op: "settlement", ID: "debt", Body: encode(r)}
		roles := []string{"holder", "review", "representative", "shutdown"}
		if !omit {
			roles = append(roles, "custodian")
		}
		if closing {
			roles = append(roles, "observer", "recipient")
			q.Op, q.ID = "settlement_close", "estate"
		} else {
			roles = append(roles, "screening")
		}
		for _, name := range roles {
			proof := e.Proof{Role: name, Issued: when, Until: when + 120, Record: sha(name)}
			v, err := o.Statement(q, proof)
			must(err)
			msg, err := jcs.Marshal(v)
			must(err)
			proof.Signature = signing.SSHSign(private[name], "coeternal-office-obligation-v1", msg)
			q.Proofs = append(q.Proofs, proof)
		}
		save("request.json", encode(q))
	}
	check := func(anchor string, want string) string {
		t.Helper()
		v, err := run([]string{"settlement", dir, o.Pin, anchor}, time.Now())
		if want == "" {
			if err == nil {
				t.Fatal("invalid handoff")
			}
			return ""
		}
		if err != nil {
			t.Fatal(err)
		}
		out := v.(obj)
		if out["status"] != want || out["broadcast"] != false || !e.Digest(out["head"].(string)) {
			t.Fatal("bad handoff status")
		}
		return out["head"].(string)
	}
	sign(now, false, true)
	check(o.Pin, "")
	sign(now, false, false)
	check(sha("untrusted"), "")
	save("trading.stop", []byte("altered shutdown"))
	check(o.Pin, "")
	save("trading.stop", []byte("shutdown proof"))
	head := check(o.Pin, "handoff_only")
	check(o.Pin, "")
	check(head, "")
	delete(r, "next")
	r["previous"], r["accounts"], r["retained"] = head, sha("accounts"), sha("retained")
	sign(now, true, false)
	check(head, "")
	r["paid"] = []obj{{"id": "debt", "transaction": "0x" + sha("tx"), "payment": sha("payment"), "received": sha("received")}}
	sign(now-300, true, false)
	check(head, "")
	sign(now, true, false)
	check(o.Pin, "")
	closed := check(head, "accounts_reconciled")
	check(closed, "")
	save("journal.json", []byte("[]"))
	check(closed, "")
}
