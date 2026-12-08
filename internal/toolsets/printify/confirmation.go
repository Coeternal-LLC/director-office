package printify

import (
	"fmt"
	"strings"
	"sync"

	"github.com/Coeternal-LLC/director-office/internal/entry"
	"github.com/Coeternal-LLC/director-office/internal/office"
	"github.com/Coeternal-LLC/director-office/internal/tools"
)

const (
	ConfirmationForm = "Printify held-order confirmation"
	Authorize        = "authorize_printify_confirmation"
	Confirm          = "printify_confirm_order"
	MaxCents         = 2000
)

type Confirmation struct {
	log             tools.LogReader
	lookup          func(string) (heldOrder, error)
	scope           string
	simulateRelease func(string) error
	mu              sync.Mutex
	// Covers the interval between tool execution and the office appending its result.
	pending map[string]bool
}

func (p *Confirmation) UseLog(l tools.LogReader) { p.log = l }
func (*Confirmation) Name() string               { return "printify" }
func (*Confirmation) Host() string               { return "director-office" }
func (*Confirmation) System() string             { return "Printify staging simulation" }
func (*Confirmation) Notes() string {
	return "Record office confirmation only for a held order named by a Director authorization. One unit per authorization. All costs in USD cents. The order stays out of production."
}
func (p *Confirmation) Specs() []tools.Spec {
	return []tools.Spec{{Name: Confirm, Operation: "update", Description: p.Notes(), Params: map[string]any{"authorization_seq": tools.Integer("Director result sequence"), "order_id": tools.String("held order ID")}, Required: []string{"authorization_seq", "order_id"}}}
}

// The rehearsal vendor owns these values. The manager cannot supply a quote or a product.
type heldOrder struct {
	id, product, status                    string
	variant, quantity, item, shipping, tax int
}

const SampleOrder = "staging-mug-order"

func rehearsalOrder(id string) (heldOrder, error) {
	switch {
	case id == SampleOrder || strings.HasPrefix(id, SampleOrder+"-"):
		return heldOrder{id, "demo-printify-mug", "on-hold", 101, 1, 950, 350, 104}, nil
	case id == "staging-shirt-order":
		return heldOrder{id, "demo-printify-shirt", "on-hold", 202, 1, 1200, 350, 124}, nil
	default:
		return heldOrder{}, fmt.Errorf("unknown staging fixture order")
	}
}

func (p *Confirmation) Proposal(id string, cap int) (map[string]any, error) {
	o, err := p.lookup(id)
	if err != nil {
		return nil, err
	}
	g := map[string]any{"order_id": id, "product_id": o.product, "variant_id": float64(o.variant), "quantity": float64(o.quantity), "max_total_cents": float64(cap), "currency": "USD", "scope": p.scope}
	total, err := validateOrder(o, g)
	if err != nil {
		return nil, err
	}
	g["quoted_total_cents"] = total
	return g, nil
}

func authorized(all []entry.Entry, seq int) (map[string]any, error) {
	if seq < 0 || seq >= len(all) {
		return nil, fmt.Errorf("no Director authorization at %d", seq)
	}
	e := all[seq]
	d := office.DecisionOf(e)
	if e["kind"] != "result" || e["role"] != "director" || e["action"] != "Director call" || e["outcome"] != "success" || d["format"] != office.DecisionFormat || d["form"] != ConfirmationForm || office.ValidAct(e) != Authorize {
		return nil, fmt.Errorf("entry %d is not a valid Director Printify authorization", seq)
	}
	ref, _ := e["refers_to"].(map[string]any)
	n, ok := entry.Int(ref["seq"])
	if !ok || n >= seq || ref["relation"] != "completes" {
		return nil, fmt.Errorf("invalid Director intent reference")
	}
	intent := all[n]
	in, _ := intent["input"].(map[string]any)
	form, _ := in["decision_form"].(map[string]any)
	request, _ := in["request"].(map[string]any)
	ctx, _ := request["context"].(map[string]any)
	proposal, _ := ctx["printify_order"].(map[string]any)
	if intent["kind"] != "intent" || intent["role"] != "director" || intent["action"] != "Director call" || form["name"] != ConfirmationForm || proposal == nil || proposal["currency"] != "USD" {
		return nil, fmt.Errorf("missing Printify proposal on Director intent")
	}
	return proposal, nil
}

func validateOrder(o heldOrder, grant map[string]any) (int, error) {
	v, vok := entry.Int(grant["variant_id"])
	q, qok := entry.Int(grant["quantity"])
	limit, lok := entry.Int(grant["max_total_cents"])
	if o.status != "on-hold" || o.id == "" || grant["order_id"] != o.id || o.product == "" || grant["product_id"] != o.product || !vok || v != o.variant || !qok || q != 1 || o.quantity != q {
		return 0, fmt.Errorf("held order does not match the Director-authorized order, product, variant and quantity")
	}
	if !lok || limit < 1 || limit > MaxCents || o.item <= 0 || o.item > MaxCents || o.shipping < 0 || o.shipping > MaxCents || o.tax < 0 || o.tax > MaxCents {
		return 0, fmt.Errorf("invalid order costs or authorization cap")
	}
	total := o.item + o.shipping + o.tax
	if total > limit {
		return 0, fmt.Errorf("all-in quote %d exceeds Director cap %d", total, limit)
	}
	return total, nil
}

func (p *Confirmation) Run(c tools.Call) (tools.Result, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	seq, ok := entry.Int(c.Args["authorization_seq"])
	if c.Name != Confirm || p.log == nil || !ok {
		return tools.Result{}, fmt.Errorf("confirmation needs a Director authorization sequence")
	}
	all := p.log.All()
	grant, err := authorized(all, seq)
	if err != nil {
		return tools.Result{}, err
	}
	id := tools.Str(c.Args, "order_id")
	if id == "" || grant["order_id"] != id {
		return tools.Result{}, fmt.Errorf("order is outside the Director authorization")
	}
	if grant["scope"] != p.scope {
		return tools.Result{}, fmt.Errorf("authorization belongs to a different shop or rehearsal")
	}
	o, err := p.lookup(id)
	if err != nil {
		return tools.Result{}, err
	}
	total, err := validateOrder(o, grant)
	if err != nil {
		return tools.Result{}, err
	}
	for _, e := range all {
		if e["kind"] != "result" || e["role"] != "manager" || e["action"] != "manager tool: "+Confirm || e["outcome"] != "success" {
			continue
		}
		out, _ := e["output"].(map[string]any)
		result, _ := out["result"].(map[string]any)
		if result["scope"] == p.scope {
			delete(p.pending, entry.Str(result["order_id"]))
		}
		if result["order_id"] == id && result["scope"] == p.scope {
			return tools.Result{}, fmt.Errorf("order already confirmed at seq %v", e["seq"])
		}
	}
	if p.pending[id] {
		return tools.Result{}, fmt.Errorf("confirmation already pending")
	}
	if p.pending == nil {
		p.pending = map[string]bool{}
	}
	p.pending[id] = true
	simulated := false
	if p.simulateRelease != nil {
		if err := p.simulateRelease(id); err != nil {
			return tools.Result{}, fmt.Errorf("simulated confirmation outcome uncertain: %w", err)
		}
		simulated = true
	}
	return tools.Result{Output: map[string]any{"status": "confirmed", "scope": p.scope, "order_id": id, "authorization_seq": seq, "product_id": o.product, "variant_id": o.variant, "quantity": o.quantity, "item_cents": o.item, "shipping_cents": o.shipping, "tax_cents": o.tax, "total_cents": total, "currency": "USD", "sent_to_production": false, "simulated_vendor_acceptance": simulated}}, nil
}

func parseHeldOrder(raw map[string]any, id string) (heldOrder, error) {
	lines, _ := raw["line_items"].([]any)
	if raw["id"] != id || len(lines) != 1 {
		return heldOrder{}, fmt.Errorf("expected the requested order with exactly one line item")
	}
	if currency, provided := raw["currency"]; provided && currency != "USD" {
		return heldOrder{}, fmt.Errorf("expected USD quote")
	}
	line, _ := lines[0].(map[string]any)
	v, vok := entry.Int(line["variant_id"])
	q, qok := entry.Int(line["quantity"])
	item, iok := entry.Int(line["cost"])
	shipping, sok := entry.Int(raw["total_shipping"])
	tax, tok := entry.Int(raw["total_tax"])
	if !vok || !qok || !iok || !sok || !tok {
		return heldOrder{}, fmt.Errorf("incomplete order quote")
	}
	return heldOrder{id, entry.Str(line["product_id"]), entry.Str(raw["status"]), v, q, item, shipping, tax}, nil
}
