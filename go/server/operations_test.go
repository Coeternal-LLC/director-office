package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"filippo.io/age"
	"github.com/Coeternal-LLC/director-office/go/internal/private"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/action"
	"github.com/Coeternal-LLC/director-office/go/internal/core"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/office"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
	"github.com/Coeternal-LLC/director-office/go/internal/store"
)

func TestOperatorJournal(t *testing.T) {
	if os.Getenv("OFFICE_CORE") == "" {
		t.Skip("make test")
	}
	type doc = map[string]any
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	sum := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	digest := func(v any) string { h, e := jcs.Hash(v); must(e); return h }
	pub, key, err := ed25519.GenerateKey(nil)
	must(err)
	witness, witnessKey, err := ed25519.GenerateKey(nil)
	must(err)
	bin := os.Getenv("L4_BIN")
	if bin == "" {
		bin = "/no/evaluator"
	}
	policy := doc{"witness": signing.PublicKeyLine(witness, ""), "reviewer": signing.PublicKeyLine(pub, ""), "evaluator": bin, "rules": []doc{{"company": "spirit", "capability": "5.2", "account": "support", "operation": "answer", "unit": "cent", "ceiling": 3}}}
	path := filepath.Join(t.TempDir(), "controls")
	raw, err := json.Marshal(policy)
	must(err)
	must(os.WriteFile(path, raw, 0600))
	token := strings.Repeat("a", 48)
	env := map[string]string{"OFFICE_CONTROLS": path, "OFFICE_CONTROLS_SHA256": sum(raw), "OFFICE_OPERATOR_SHA256": sum([]byte(token))}
	socket, _ := fakeDstack(t)
	conf := core.Config{Service: doc{}, Data: t.TempDir(), SignerSocket: socket, Charter: filepath.Join(t.TempDir(), "edition"), Checkpoint: filepath.Join(t.TempDir(), "state")}
	must(os.WriteFile(conf.Charter, []byte("fixture"), 0600))
	s := new(server)
	must(s.controls(&conf, func(k string) string { return env[k] }))
	if !s.ops.permit("") || s.ops.permit("8.7") {
		t.Fatal("ordinary mode")
	}
	must(os.WriteFile(path+".stop", []byte("temporary"), 0600))
	if s.ops.permit("") || s.ops.permit("8.7") {
		t.Fatal("temporary stop")
	}
	must(os.WriteFile(path+".stop", []byte("settlement\n"), 0600))
	if s.ops.permit("5.2") || !s.ops.permit("8.7") {
		t.Fatal("separate settlement")
	}
	must(os.Remove(path + ".stop"))
	reader, err := age.GenerateHybridIdentity()
	must(err)
	files := &office.PrivateFiles{Dir: t.TempDir(), Recipients: []age.Recipient{reader.Recipient()}}
	start := func() {
		c, keys, e := core.Open(conf)
		must(e)
		s.authority = c
		st, e := store.FromCore(c)
		must(e)
		s.office = &office.Office{Store: st, Service: conf.Service, Private: files}
		_, e = s.office.AttestStartup(doc{"signing_keys": keys})
		must(e)
	}
	start()
	defer func() { s.authority.Close() }()
	// Depth errors must be local to the call, never close the authority pipe.
	for _, n := range []int{119, 118} {
		deep := json.RawMessage(strings.Repeat("[", n) + "0" + strings.Repeat("]", n))
		e := s.authority.Call("read", doc{"seq": 0, "deep": deep, "escaped": strings.Repeat("\"[", 200)}, nil)
		if n == 119 && e != core.ErrDenied || n == 118 && e != nil {
			t.Fatalf("depth %d: %v", n, e)
		}
	}
	sends := 0
	var later context.Context
	s.ops.adapters["mail"] = func(ctx context.Context, in json.RawMessage, run action.Run) (any, error) {
		return run(action.Plan{Capability: "5.2", Company: "spirit", Account: "support", Operation: "answer", Key: digest(string(in)), Unit: "cent", Amount: 2, Payload: in}, func(id string) (any, error) {
			later = ctx
			if e := action.Check(ctx, id); e != nil {
				return nil, e
			}
			sends++
			return nil, context.DeadlineExceeded
		})
	}
	req := doc{"adapter": "mail", "mode": "prepare", "input": doc{"case": "private-value"}}
	call := func(access string, code int) doc {
		t.Helper()
		b, e := json.Marshal(req)
		must(e)
		r := httptest.NewRequest("POST", "/operations", bytes.NewReader(b))
		r.Header.Set("Authorization", "Bearer "+access)
		w := httptest.NewRecorder()
		s.routes().ServeHTTP(w, r)
		if w.Code != code {
			t.Fatalf("%s: %d %s", req["mode"], w.Code, w.Body)
		}
		var v doc
		if code == 200 {
			must(json.Unmarshal(w.Body.Bytes(), &v))
		}
		return v
	}
	sign := func(body doc) doc {
		return doc{"body": body, "signature": signing.SSHSign(key, "coeternal-operation-v1", []byte(digest(body)))}
	}
	call("anonymous", 401)
	proposal := call(token, 200)["proposal"]
	now := time.Now().Unix()
	e := doc{"applicable_rule": "Verified", "power": "Verified", "separate_power": "Missing", "eligibility": "Verified", "combined_access": "Verified", "conditions": "Verified", "restrictions": "Verified", "specific": doc{"recipient": "Verified", "content": "Verified", "disclosure": "Missing"}}
	body := doc{"proposal": proposal, "evidence": e, "sources_sha256": digest("evidence"), "cutoff": now, "expires": now + 400}
	req["mode"], req["proof"] = "reserve", sign(body)
	req["input"] = doc{"case": "substitution"}
	call(token, 409)
	req["input"] = doc{"case": "private-value"}
	if call(token, 200)["state"] != "refused" || sends != 0 {
		t.Fatal("missing disclosure")
	}
	call(token, 409) // old head
	if os.Getenv("L4_BIN") == "" {
		return
	}
	req["mode"] = "prepare"
	delete(req, "proof")
	body["proposal"] = call(token, 200)["proposal"]
	e["specific"].(doc)["disclosure"] = "Verified"
	req["mode"], req["proof"] = "reserve", sign(body)
	resp := call(token, 200)
	if resp["state"] != "unknown" || sends != 1 || action.Check(later, resp["id"].(string)) == nil {
		t.Fatalf("bad lifetime: %v", resp)
	}
	saved, err := filepath.Glob(filepath.Join(files.Dir, "operations", "*.age"))
	must(err)
	found := false
	for _, file := range saved {
		b, err := os.ReadFile(file)
		must(err)
		m, err := private.Open(b, reader)
		must(err)
		if m["reservation"] == resp["seq"] && digest(m["review"]) == digest(resp["review"]) {
			found = true
		}
	}
	if !found {
		t.Fatal("review cannot be recovered")
	}
	s.authority.Close()
	missing := conf
	missing.Controls, missing.ControlsPath, missing.Service = nil, "", doc{}
	if c, _, err := core.Open(missing); err == nil {
		c.Close()
		t.Fatal("dropped Office controls")
	}
	start()
	call(token, 409)
	rows := s.office.Store.All()
	all, _ := json.Marshal(rows)
	if bytes.Contains(all, []byte("private-value")) {
		t.Fatal("private data published")
	}
	h := digest("verified receipt")
	req = doc{"mode": "reconcile", "id": resp["id"], "seq": resp["seq"], "receipt_sha256": h, "proof": sign(doc{"receipt_sha256": h, "reservation": rows[int(resp["seq"].(float64))]["entry_sha256"]})}
	call(token, 409) // approval key is not a receipt witness
	key = witnessKey
	req["proof"] = sign(req["proof"].(doc)["body"].(doc))
	call(token, 200)
	call(token, 409)
	req = doc{"adapter": "mail", "mode": "prepare", "input": doc{"case": "another"}}
	call(token, 409) // spent capacity survives a restart
}

type pageWriter struct {
	*httptest.ResponseRecorder
	deadline time.Time
	resets   int
}

func (w *pageWriter) SetWriteDeadline(t time.Time) error { w.resets++; w.deadline = t; return nil }

func TestPageSlots(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Append(map[string]any{"seq": 0.0, "text": strings.Repeat("x", 256<<10)}); err != nil {
		t.Fatal(err)
	}
	s := server{office: &office.Office{Store: st}, pages: make(chan struct{}, 1)}
	r := httptest.NewRequest("GET", "/entries", nil)
	s.pages <- struct{}{}
	busy := httptest.NewRecorder()
	s.entries(busy, r)
	if busy.Code != 503 || busy.Header().Get("Retry-After") != "1" {
		t.Fatal(busy.Code)
	}
	<-s.pages
	w := &pageWriter{ResponseRecorder: httptest.NewRecorder()}
	s.entries(w, r)
	if w.Code != 200 || w.resets != 3 || time.Until(w.deadline) <= 0 || time.Until(w.deadline) > 10*time.Second || len(s.pages) != 0 {
		t.Fatal(w.Code, w.deadline)
	}
}

func TestReviewReportsBacklog(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := server{office: &office.Office{Store: st}}
	s.cfg.Callers = map[string][32]byte{"reviewer": sha256.Sum256([]byte("token"))}
	for _, code := range []int{200, 500} {
		r := httptest.NewRequest("POST", "/review", nil)
		r.Header.Set("Authorization", "Bearer token")
		w := httptest.NewRecorder()
		s.review(w, r)
		var out map[string]any
		if w.Code != code || json.Unmarshal(w.Body.Bytes(), &out) != nil || out["backlog_unknown"] != false {
			t.Fatal(w.Code, w.Body)
		}
		if code == 200 {
			if out["remaining"] != 0.0 || out["next"] != -1.0 {
				t.Fatal(out)
			}
			if err := st.Append(map[string]any{"seq": 0.0, "role": "manager"}); err != nil {
				t.Fatal(err)
			}
		} else if out["remaining"] != 1.0 || out["next"] != 0.0 || out["backlog_problem"] != "cannot identify manager for activity at seq 0" {
			t.Fatal(out)
		}
	}
}
