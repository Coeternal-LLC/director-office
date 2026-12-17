package office

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/mirror"
	"github.com/Coeternal-LLC/director-office/go/internal/private"
)

// mirrors copies the office's whole log with the real mirror, which refuses a log that fails its
// check (entry.VerifyChain) or that leaks personal data.
func mirrors(t *testing.T, o *Office, signatures bool) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		from, _ := strconv.Atoi(r.URL.Query().Get("from"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		w.Write(append(bytes.Join(o.Store.Lines(from, limit), []byte("\n")), '\n'))
	}))
	defer srv.Close()
	got, err := mirror.Run(srv.URL, t.TempDir(), signatures)
	if err != nil || len(got) != o.Store.Len() {
		t.Fatalf("mirrored %d of %d entries: %v", len(got), o.Store.Len(), err)
	}
}

func TestMirrorTakesAWholeCardOrder(t *testing.T) {
	c, fs, fp := newPrintingCards(t)
	if _, err := c.Office.AttestStartup(evidence(signer(t).PublicKeys(), "")); err != nil {
		t.Fatal(err)
	}
	id, sid := payOrder(t, c, fs)
	if err := c.HandleEvent(event("checkout.session.completed", sid)); err != nil || len(fp.orders) != 1 {
		t.Fatal(err, fp.orders)
	}
	if v, _ := c.CardOrderView(id); v["state"] != "paid" || v["print"].(map[string]any)["state"] != "placed" {
		t.Fatalf("%v", v)
	}
	mirrors(t, c.Office, true)
}

// Entries from before the reference was the input's hash carry the order id there: the orders they
// tell of are still found, beside new ones.
func TestCardOrdersWithOldReferencesAreStillRead(t *testing.T) {
	c, fs, _ := newPrintingCards(t)
	id, sid := payOrder(t, c, fs)
	if err := c.HandleEvent(event("checkout.session.completed", sid)); err != nil {
		t.Fatal(err)
	}
	for _, e := range c.Office.Store.All() { // the log is append-only, so rewrite it in memory
		if e["kind"] == "intent" {
			e["reference"] = id
		}
	}
	payOrder(t, c, fs)
	if o := CardOrders(c.Office.Store.All())[id]; o == nil || o.State != "paid" || o.PrintState != "placed" {
		t.Fatalf("%+v", o)
	}
	if n, err := c.PrintPending(); n != 0 || err != nil {
		t.Fatal("printed an old order again", n, err)
	}
}

func TestEveryIntentReferencesItsInput(t *testing.T) {
	o, _, _ := githubOffice(t, "DECISION: grant")
	_, res, refused, err := o.ProposeGrant("rachel", shipGrant())
	if err != nil || refused != "" {
		t.Fatal(refused, err)
	}
	seq, _ := entry.Int(res["seq"])
	if _, _, refused, err := o.IssueToken("ship", seq, nil, nil); err != nil || refused != "" {
		t.Fatal(refused, err)
	}
	// A secret the office replaces in an input is replaced before the input is hashed.
	o.Guard = &private.Guard{}
	o.Guard.Add("a-secret-the-office-holds")
	if _, err := o.append(map[string]any{"kind": "intent", "operation": "read", "action": "test", "role": "service", "system": "test",
		"outcome": "pending", "input": map[string]any{"text": "a-secret-the-office-holds"}, "reference": "wrong"}); err != nil {
		t.Fatal(err)
	}
	if p := entry.VerifyChain(o.Store.All(), false); len(p) > 0 {
		t.Fatal(p)
	}
}
