package merchant

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/action"
	"github.com/Coeternal-LLC/director-office/go/internal/printify"
	"github.com/Coeternal-LLC/director-office/go/internal/stripe"
)

func TestLogicalReservations(t *testing.T) {
	s := &service{studio: &studio{key: "local", model: "local/model"}, processor: &stripe.Client{}, account: "acct_shop", printer: &printify.Client{Shop: "shop"}, call: func(string, any, any) error { t.Fatal("contacted a provider during preparation"); return nil }}
	sum := strings.Repeat("d", 64)
	order := strings.Repeat("a", 32)
	ship := int64(210)
	q := request{Action: "place", Order: order, Opening: json.RawMessage(`{"value":"test"}`), Settlement: json.RawMessage(`{"time":1}`), Proof: "first", ItemCost: 800, Quote: &ship, Manual: true}
	other := q
	other.Settlement, other.Proof = json.RawMessage(`{"time":2}`), "replacement"
	release := q
	release.Action, release.Provider, release.Snapshot, release.HardCap, release.Max = "release", "order1", sum, true, 1200
	cancel := release
	cancel.Action = "cancel"
	capture := func(input any, pretty bool) action.Plan {
		t.Helper()
		data := object{"adapter": "merchant", "mode": "prepare", "input": input}
		raw, _ := json.Marshal(data)
		if pretty {
			raw, _ = json.MarshalIndent(data, "", "  ")
		}
		var p action.Plan
		_, err := action.Execute(t.Context(), raw, map[string]action.Handler{"merchant": s.handle}, func(op string, args, out any) error {
			p = args.(object)["plan"].(action.Plan)
			return nil
		}, func(string) bool { return true })
		if err != nil || !digest.MatchString(p.Key) {
			t.Fatal("missing preparation key", err)
		}
		return p
	}
	for _, input := range []any{q, release, cancel,
		artRequest{Action: "generate", Nonce: "art", PublicPrompt: "test", Model: s.studio.model},
		product{Action: "make_product", Title: "test", Design: sum, Price: 1000, Variant: 1, Blueprint: 1, Provider: 2, Position: "front"},
		refundRequest{Action: "refund", Seller: "spirit", Order: order, Session: "cs_test_o", Payment: "pi_t", Amount: 1700, Evidence: sum},
		invoiceRequest{Action: "invoice", Order: order, Terms: sum, Subtotal: 500, Total: 550},
	} {
		a, b := capture(input, false), capture(input, true)
		if a.Key != b.Key || a.Payload == b.Payload || a.Amount > 0 && a.Unit != "usd_cent" && a.Unit != "requests" {
			t.Fatal("bad normalized obligation", a.Operation)
		}
	}
	if capture(q, false).Key != capture(other, true).Key || capture(cancel, true).Key != capture(release, false).Key {
		t.Fatal("proof refresh or alternate disposition received fresh capacity")
	}
}
