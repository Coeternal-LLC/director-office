package printify

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Coeternal-LLC/director-office/internal/entry"
	"github.com/Coeternal-LLC/director-office/internal/office"
	"github.com/Coeternal-LLC/director-office/internal/tools"
)

type confirmHistory []entry.Entry

func (h confirmHistory) All() []entry.Entry { return h }

func grantFor(p *Confirmation, id string, cap int) (confirmHistory, error) {
	proposal, err := p.Proposal(id, cap)
	if err != nil {
		return nil, err
	}
	return confirmHistory{
		{"kind": "intent", "role": "director", "action": "Director call", "input": map[string]any{"decision_form": map[string]any{"name": ConfirmationForm}, "request": map[string]any{"context": map[string]any{"printify_order": proposal}}}},
		{"kind": "result", "role": "director", "action": "Director call", "outcome": "success", "refers_to": map[string]any{"seq": float64(0), "relation": "completes"}, "output": map[string]any{"decision": map[string]any{"format": office.DecisionFormat, "form": ConfirmationForm, "act": Authorize, "status": "valid"}}},
	}, nil
}
func confirmCall(id string) tools.Call {
	return tools.Call{Name: Confirm, Args: map[string]any{"authorization_seq": float64(1), "order_id": id}}
}

func TestConfirmationPolicy(t *testing.T) {
	for _, name := range []string{"changed product", "changed variant", "two units", "not held", "tax over cap", "wrong scope", "text only", "invalid act", "missing grant", "wrong id", "code cap"} {
		t.Run(name, func(t *testing.T) {
			o, _ := rehearsalOrder(SampleOrder)
			p := &Confirmation{scope: "test", lookup: func(string) (heldOrder, error) { return o, nil }}
			h, err := grantFor(p, SampleOrder, 1500)
			if err != nil {
				t.Fatal(err)
			}
			p.UseLog(h)
			c := confirmCall(SampleOrder)
			switch name {
			case "changed product":
				o.product = "other"
			case "changed variant":
				o.variant++
			case "two units":
				o.quantity = 2
			case "not held":
				o.status = "in-production"
			case "tax over cap":
				o.tax = 201
			case "wrong scope":
				p.scope = "other-shop"
			case "text only":
				h[1]["output"] = map[string]any{"content": "approved"}
			case "invalid act":
				office.DecisionOf(h[1])["status"] = "invalid"
			case "missing grant":
				c.Args["authorization_seq"] = float64(9)
			case "wrong id":
				c.Args["order_id"] = "staging-shirt-order"
			case "code cap":
				if _, err := p.Proposal(SampleOrder, MaxCents+1); err == nil {
					t.Fatal("allowed over hard cap")
				}
				return
			}
			if _, err := p.Run(c); err == nil {
				t.Fatal("unexpected confirmation")
			}
		})
	}
}

func TestConcurrentConfirmAndRestart(t *testing.T) {
	p := &Confirmation{scope: "fixture", lookup: rehearsalOrder}
	h, err := grantFor(p, SampleOrder, 1500)
	if err != nil {
		t.Fatal(err)
	}
	p.UseLog(h)
	var wg sync.WaitGroup
	successes := make(chan tools.Result, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r, err := p.Run(confirmCall(SampleOrder)); err == nil {
				successes <- r
			}
		}()
	}
	wg.Wait()
	close(successes)
	if len(successes) != 1 {
		t.Fatalf("confirmed %d times", len(successes))
	}
	r := <-successes
	out := r.Output.(map[string]any)
	if out["total_cents"] != 1404 || out["sent_to_production"] != false || r.Amount != "" {
		t.Fatal(out)
	}
	h = append(h, entry.Entry{"role": "manager", "kind": "result", "action": "manager tool: " + Confirm, "outcome": "success", "output": map[string]any{"result": out}})
	restored := &Confirmation{scope: p.scope, lookup: rehearsalOrder}
	restored.UseLog(h)
	if _, err := restored.Run(confirmCall(SampleOrder)); err == nil || !strings.Contains(err.Error(), "already confirmed") {
		t.Fatal(err)
	}
}

func TestHeldOrderConfirmationOnlyReadsVendor(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/v1/shops/42/orders/abc.json" {
			t.Errorf("unexpected vendor request %s %s", r.Method, r.URL.Path)
			http.Error(w, "unexpected", 400)
			return
		}
		calls.Add(1)
		fmt.Fprint(w, `{"id":"abc","status":"on-hold","line_items":[{"product_id":"mug","variant_id":101,"quantity":1,"cost":950}],"total_shipping":350,"total_tax":104}`)
	}))
	defer srv.Close()
	ts, _, err := New(envOf(map[string]string{"PRINTIFY_API_TOKEN": "fixture", "PRINTIFY_SHOP_ID": "42", "PRINTIFY_MANUAL_APPROVAL": "on", "PRINTIFY_CONFIRM_CURRENCY": "USD", "PRINTIFY_BASE_URL": srv.URL}))
	if err != nil {
		t.Fatal(err)
	}
	p := ts.(*Printify)
	h, err := grantFor(p.confirmation, "abc", 1500)
	if err != nil {
		t.Fatal(err)
	}
	p.UseLog(h)
	if _, err = p.Run(confirmCall("abc")); err != nil || calls.Load() != 2 {
		t.Fatalf("err=%v reads=%d", err, calls.Load())
	}
}

func TestRehearsalExercisesSimulatedVendorAcceptance(t *testing.T) {
	p, err := newRehearsalConfirmation()
	if err != nil {
		t.Fatal(err)
	}
	h, err := grantFor(p, SampleOrder, 1500)
	if err != nil {
		t.Fatal(err)
	}
	p.UseLog(h)
	accepted := 0
	send := p.simulateRelease
	p.simulateRelease = func(id string) error { accepted++; return send(id) }
	if _, err = p.Run(confirmCall("staging-shirt-order")); err == nil {
		t.Fatal("accepted unauthorized order")
	}
	r, err := p.Run(confirmCall(SampleOrder))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.Run(confirmCall(SampleOrder)); err == nil {
		t.Fatal("accepted replay")
	}
	out := r.Output.(map[string]any)
	if accepted != 1 || out["simulated_vendor_acceptance"] != true || out["sent_to_production"] != false {
		t.Fatal(out, accepted)
	}
}

type heldRoundTrip func(*http.Request) (*http.Response, error)

func (f heldRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestHeldShopModeDoesOnlyOrderReads(t *testing.T) {
	env := map[string]string{"SHOP": "testnet", "ANCHOR_CHAIN_ID": "84532", "PRINTIFY_CONFIRM_REHEARSAL": "held-read-only", "PRINTIFY_CONFIRM_CURRENCY": "USD", "PRINTIFY_SHOP_ID": "42", "PRINTIFY_API_TOKEN": "fixture"}
	ts, _, err := New(envOf(env))
	if err != nil {
		t.Fatal(err)
	}
	p := ts.(*HeldShop)
	if specs := p.Specs(); len(specs) != 1 || specs[0].Name != Confirm {
		t.Fatal(specs)
	}
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	var reads int
	http.DefaultTransport = heldRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.URL.String() != "https://api.printify.com/v1/shops/42/orders/abc.json" {
			t.Fatalf("unexpected %s %s", r.Method, r.URL)
		}
		reads++
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"id":"abc","status":"on-hold","line_items":[{"product_id":"mug","variant_id":101,"quantity":1,"cost":950}],"total_shipping":350,"total_tax":104,"address_to":{"address1":"private"}}`))}, nil
	})
	h, err := grantFor(p.Confirmation, "abc", 1500)
	if err != nil {
		t.Fatal(err)
	}
	p.UseLog(h)
	res, err := p.Run(confirmCall("abc"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.Proposal("abc", 1500); err != nil {
		t.Fatal(err)
	}
	payload := fmt.Sprint(res.Output)
	if reads != 3 || strings.Contains(payload, "private") || res.Output.(map[string]any)["sent_to_production"] != false {
		t.Fatalf("reads=%d output=%s", reads, payload)
	}
}
