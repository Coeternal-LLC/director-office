package office

import (
	"bytes"
	"maps"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/mirror"
	"github.com/Coeternal-LLC/director-office/go/internal/private"
)

// mirrorSignedOrder copies the office's whole log with the real mirror, which refuses a log that fails its
// check (entry.VerifyChain) or that leaks personal data.
func mirrorSignedOrder(t *testing.T, o *Office) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		from, _ := strconv.Atoi(r.URL.Query().Get("from"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		w.Write(append(bytes.Join(o.Store.Lines(from, limit), []byte("\n")), '\n'))
	}))
	defer srv.Close()
	got, err := mirror.Run(srv.URL, t.TempDir(), true)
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
	mirrorSignedOrder(t, c.Office)
}

// Entries from before the reference was the input's hash carry the order id there: the orders they
// tell of are still found, beside new ones.
func TestCardOrdersWithOldReferencesAreStillRead(t *testing.T) {
	c, fs, _ := newPrintingCards(t)
	id, sid := payOrder(t, c, fs)
	if err := c.HandleEvent(event("checkout.session.completed", sid)); err != nil {
		t.Fatal(err)
	}
	// Model a mixed history on detached copies. Never alter a signed record.
	first := c.Office.Store.Len()
	second, _ := payOrder(t, c, fs)
	rows := c.Office.Store.All()
	for i, e := range rows[:first] {
		if e["kind"] == "intent" {
			rows[i] = maps.Clone(e)
			rows[i]["reference"] = id
		}
	}
	orders := CardOrders(rows)
	if o := orders[id]; o == nil || o.State != "paid" || o.PrintState != "placed" {
		t.Fatalf("old order %+v", o)
	}
	if o := orders[second]; o == nil || o.State != "open" {
		t.Fatalf("new order %+v", o)
	}
	if n, err := c.PrintPending(); n != 0 || err != nil {
		t.Fatal("printed an order again", n, err)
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
