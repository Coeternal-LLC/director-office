package shop

import (
	"strings"
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/approval"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
)

// storeLog is a company log in memory, as the store reads it.
type storeLog []entry.Entry

func (l *storeLog) add(e entry.Entry) int {
	e["seq"] = float64(len(*l))
	*l = append(*l, e)
	return len(*l) - 1
}

func (l *storeLog) decide(prop map[string]any, answer string) int {
	rs := l.add(entry.Entry{"kind": "intent", "role": "director", "operation": "decide",
		"input": map[string]any{"request": map[string]any{"context": map[string]any{approval.ProposalKey: prop}}}})
	return l.add(entry.Entry{"kind": "result", "role": "director", "operation": "decide", "outcome": "success",
		"refers_to": map[string]any{"seq": float64(rs), "relation": "completes"}, "output": map[string]any{"content": answer}})
}

func (l *storeLog) tool(action string, result map[string]any) int {
	return l.add(entry.Entry{"kind": "result", "role": "manager", "action": action, "outcome": "success",
		"output": map[string]any{"result": result}})
}

func (l *storeLog) product() int {
	as := l.decide(map[string]any{"kind": PrintProposalKind, "title": "Tee", "price_cents": 2500.0}, "DECISION: authorize")
	return l.tool(draftAction, map[string]any{"authorization_seq": float64(as), "product": map[string]any{"id": "prod1", "title": "renamed by Printify",
		"variants": []any{map[string]any{"id": 42.0, "title": "Black / M", "price": 1.0}},
		"mockups": []any{map[string]any{"src": "https://evil.example/x.png", "is_default": true},
			map[string]any{"src": "https://images-api.printify.com/mockup/prod1/42/x.jpg"}}}})
}

func TestListings(t *testing.T) {
	l := &storeLog{}
	ps := l.product()
	d, err := Draft(*l, ps, 42)
	if err != nil || d.Title != "Tee (Black / M)" || d.PriceCents != 2500 || d.VendorID != "prod1" ||
		d.Mockup != "https://images-api.printify.com/mockup/prod1/42/x.jpg" {
		t.Fatalf("%+v %v", d, err)
	}
	if _, err := Draft(*l, ps, 43); err == nil {
		t.Fatal("a variant the product does not have")
	}
	if _, err := Draft(*l, ps-1, 42); err == nil {
		t.Fatal("a Director decision is not a product")
	}
	list := func(n float64) { l.tool(ListAction, map[string]any{"listing_id": d.ID, "max_supply": n}) }
	list(5)
	l.tool(UnlistAction, map[string]any{"listing_id": d.ID})
	if got := Listings(*l); len(got) != 1 || got[0].Listed || got[0].MaxSupply != 5 {
		t.Fatalf("after unlisting: %+v", got)
	}
	list(7)
	if got := Listings(*l); len(got) != 1 || !got[0].Listed || got[0].MaxSupply != 7 || got[0].PriceCents != 2500 {
		t.Fatalf("after listing again: %+v", got)
	}
	for _, id := range []string{"cert-1", "print-1", "print-01-42", "print-1-x", "print--1-42"} {
		if _, _, err := ParseListingID(id); err == nil {
			t.Errorf("%q read as a listing id", id)
		}
	}
}

func TestStoreOpenFollowsTheLatestDecision(t *testing.T) {
	l := &storeLog{}
	want := func(open bool, seq int) {
		t.Helper()
		if o, s := StoreOpen(*l); o != open || s != seq {
			t.Fatalf("open %v by seq %d, want %v by %d", o, s, open, seq)
		}
	}
	set := func(open any, answer string) int {
		return l.decide(map[string]any{"kind": StoreKind, "open": open}, answer)
	}
	want(true, -1)
	closed := set(false, "DECISION: authorize")
	want(false, closed)
	set(true, "DECISION: authorize, once stock is checked") // conditional: changes nothing
	want(false, closed)
	opened := set(true, "DECISION: authorize")
	want(true, opened)
	want(false, set("yes", "DECISION: authorize"))
}

func TestReadStoreSettings(t *testing.T) {
	base := map[string]string{"SHOP": "testnet", "SHOP_WALLET": "testnet", "OFFICE_URL": "https://office.example/"}
	read := func(k, v string) (StoreSettings, string) {
		return ReadStoreSettings(func(x string) string {
			if x == k {
				return v
			}
			return base[x]
		})
	}
	if s, why := read("", ""); why != "" || s != (StoreSettings{"https://office.example", 15, 10, 60}) {
		t.Fatalf("%+v %q", s, why)
	}
	for k, v := range map[string]string{"SHOP_WALLET": "live", "SHOP": "", "OFFICE_URL": "http://office.example",
		"SHOP_PRINT_TAX_PERCENT": "31", "SHOP_QUOTES_PER_MINUTE": "0", "SHOP_PAYMENTS_PER_MINUTE": "x"} {
		if _, why := read(k, v); !strings.Contains(why, k) {
			t.Errorf("%s=%q: %q", k, v, why)
		}
	}
	if _, why := ReadStoreSettings(func(string) string { return "" }); why == "" {
		t.Fatal("on by default")
	}
}
