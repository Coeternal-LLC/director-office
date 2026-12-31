package merchant

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/Coeternal-LLC/director-office/go/internal/action"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/printify"
	"github.com/Coeternal-LLC/director-office/go/internal/storefront"
)

type request struct {
	Action     string          `json:"action"`
	Order      string          `json:"order_id"`
	Opening    json.RawMessage `json:"opening"`
	Nonce      string          `json:"nonce,omitempty"`
	ItemCost   int64           `json:"item_cents,omitempty"`
	Quote      *int64          `json:"standard_cents,omitempty"`
	Settlement json.RawMessage `json:"settlement,omitempty"`
	Proof      string          `json:"settlement_signature,omitempty"`
	Provider   string          `json:"provider_order,omitempty"`
	Snapshot   string          `json:"provider_snapshot_sha256,omitempty"`
	Manual     bool            `json:"manual_approval_verified,omitempty"`
	HardCap    bool            `json:"hard_cap_verified,omitempty"`
	Max        int64           `json:"max_cents,omitempty"`
}

type delivery struct {
	Item    string
	Variant int64
	Address storefront.Address
	Pending string
}

func (s *service) print(ctx context.Context, raw json.RawMessage, run action.Run) (any, error) {
	var q request
	if s.printer == nil || s.call == nil || !exact(raw, &q) || !orderID.MatchString(q.Order) || q.Provider != "" && !slug.MatchString(q.Provider) {
		return nil, denied
	}
	p := action.Plan{Company: "spirit", Account: s.printer.Shop, Operation: "print_" + q.Action, Capability: "2.5", Payload: q}
	switch q.Action {
	case "quote":
		p.Capability = "2.4"
		fallthrough
	case "inspect":
		p.Key, _ = jcs.Hash([]string{"coeternal/print-read/v1", q.Action, q.Order, q.Nonce})
		if !slug.MatchString(q.Nonce) {
			return nil, denied
		}
	case "place", "release", "cancel":
		// A changed approval, endpoint or price cannot authorize an extra
		// placement. Release and cancel compete for one disposition.
		family := "place"
		if q.Action == "place" && (q.Provider != "" || q.Snapshot != "" || q.ItemCost < 1) {
			return nil, denied
		}
		if q.Action != "place" {
			if q.Provider == "" || !digest.MatchString(q.Snapshot) {
				return nil, denied
			}
			family = "disposition"
		}
		if q.Action != "cancel" && (!q.Manual || q.Quote == nil || *q.Quote < 0 || len(q.Settlement) == 0 || q.Proof == "") {
			return nil, denied
		}
		if q.Action == "release" {
			if !q.HardCap || q.Max < 1 || q.Max >= 1<<53 {
				return nil, denied
			}
			p.Capability, p.Unit, p.Amount = "2.6", "usd_cent", q.Max
		}
		p.Key, _ = jcs.Hash(object{"domain": "coeternal/print/" + family, "order": q.Order})
	default:
		return nil, denied
	}
	return run(p, func(id string) (any, error) {
		if action.Check(ctx, id) != nil {
			return nil, denied
		}
		read := q
		if q.Action == "cancel" {
			read.Action = "inspect"
		}
		d, err := s.delivery(read)
		if err != nil {
			return nil, denied
		}
		return s.dispatch(ctx, id, q, d)
	})
}

func (s *service) delivery(q request) (d delivery, err error) {
	err = s.call("commerce", object{"op": "delivery", "effect": q.Action, "order_id": q.Order,
		"opening": q.Opening, "settlement": q.Settlement, "proof": q.Proof, "provider": q.Provider, "snapshot": q.Snapshot}, &d)
	return d, err
}

func (s *service) dispatch(ctx context.Context, id string, q request, d delivery) (any, error) {
	printer := s.printer
	a := d.Address
	if !slug.MatchString(d.Item) || d.Variant < 1 || a.Country != "US" {
		return nil, denied
	}
	address := printify.Address{FirstName: a.FirstName, LastName: a.LastName, Country: a.Country, Region: a.Region,
		Address1: a.Address1, Address2: a.Address2, City: a.City, Zip: a.ZIP}
	items := []printify.LineItem{{ProductID: d.Item, VariantID: d.Variant, Quantity: 1}}
	if action.Check(ctx, id) != nil {
		return nil, denied
	}
	// A payment or withdrawal can change while pricing or fetching the held order.
	// Recheck the original binding and the live ticket at the last dispatch boundary.
	fresh := func() bool {
		check := q
		if q.Action == "place" {
			check.Action = "release"
		}
		now, err := s.delivery(check)
		return err == nil && now == d && action.Check(ctx, id) == nil
	}
	if q.Action == "quote" || q.Action == "place" {
		product, err := printer.Product(d.Item)
		item, ok := variantCost(product, d)
		if err != nil || !ok || action.Check(ctx, id) != nil {
			return nil, denied
		}
		quote, err := printer.ShippingCost(address, items)
		ship, ok := entry.Int(quote["standard"])
		if err != nil || !ok {
			return nil, uncertain
		}
		if q.Action == "quote" {
			return object{"order_id": q.Order, "standard_cents": ship, "item_cents": item}, nil
		}
		if q.Quote == nil || *q.Quote != int64(ship) || q.ItemCost != int64(item) || !fresh() {
			return nil, denied
		}
		reply, err := printer.CreateOrder(q.Order, "Spirit "+q.Order, address, items)
		if err != nil || !slug.MatchString(entry.Str(reply["id"])) {
			return nil, uncertain
		}
		q.Provider = entry.Str(reply["id"])
	}
	if q.Provider == "" && q.Action == "inspect" {
		result, err := printer.FindOrder(q.Order)
		rows, _ := result["data"].([]any)
		if err != nil || len(rows) != 1 || result["total"] != float64(1) {
			return nil, uncertain
		}
		item, _ := rows[0].(object)
		q.Provider = entry.Str(item["id"])
	}
	if !slug.MatchString(q.Provider) {
		return nil, uncertain
	}
	view, err := printer.Order(q.Provider)
	if err != nil || !matches(q, d, view) {
		return nil, uncertain
	}
	status := entry.Str(view["status"])
	snapshot, err := jcs.Hash(view)
	if err != nil || !slug.MatchString(status) {
		return nil, uncertain
	}
	out := object{"order_id": q.Order, "provider_order": q.Provider, "status": status, "snapshot_sha256": snapshot}
	if status != "on-hold" {
		if q.Action != "inspect" {
			return nil, uncertain
		}
		// The dispatch acknowledgement alone never closes the request.
		// Match the held order and read back the same cancellation.
		if d.Pending != "" && (status == "cancelled" || status == "canceled") {
			if q.Provider != d.Pending || action.Check(ctx, id) != nil {
				return nil, uncertain
			}
			q.Action, q.Snapshot = "cancelled", snapshot
			if _, err := s.delivery(q); err != nil {
				return nil, uncertain
			}
		}
		return out, nil
	}
	cost, ship, ok := heldCost(view)
	if !ok {
		return nil, uncertain
	}
	out["charge_cents"] = cost
	if q.Action == "place" && ship != *q.Quote {
		return nil, uncertain
	}
	if q.Action == "inspect" || q.Action == "place" {
		return out, nil
	}
	if snapshot != q.Snapshot || !fresh() {
		return nil, denied
	}
	switch q.Action {
	case "release":
		if q.Quote == nil || ship != *q.Quote || q.Max < cost || !q.Manual || !q.HardCap {
			return nil, denied
		}
		reply, err := printer.SendToProduction(q.Provider)
		if err != nil || reply["id"] != q.Provider {
			return nil, uncertain
		}
	case "cancel":
		if _, err := printer.CancelOrder(q.Provider); err != nil {
			return nil, uncertain
		}
	default:
		return nil, denied
	}
	return object{"order_id": q.Order, "provider_order": q.Provider, "submitted": q.Action, "confirmation": "inspect"}, nil
}

func matches(q request, d delivery, v object) bool {
	meta, _ := v["metadata"].(object)
	lines, _ := v["line_items"].([]any)
	if v["id"] != q.Provider || meta["shop_order_id"] != q.Order || meta["is_reprint"] == true || len(lines) != 1 || v["shipping_method"] != float64(1) {
		return false
	}
	item, _ := lines[0].(object)
	if item["product_id"] != d.Item || item["variant_id"] != float64(d.Variant) || item["quantity"] != float64(1) {
		return false
	}
	wanted, _ := jcs.Plain(d.Address)
	addr, _ := v["address_to"].(object)
	for k, field := range wanted.(object) {
		if (addr[k] == nil && field != "") || entry.Str(addr[k]) != field {
			return false
		}
	}
	return strings.TrimSpace(entry.Str(addr["email"])) == ""
}

func heldCost(v object) (cost, shipping int64, ok bool) {
	items, _ := v["line_items"].([]any)
	if len(items) != 1 {
		return 0, 0, false
	}
	line, _ := items[0].(object)
	item, a := entry.Int(line["cost"])
	ship, b := entry.Int(v["total_shipping"])
	tax, c := entry.Int(v["total_tax"])
	if !a || !b || !c || item < 1 || line["shipping_cost"] != v["total_shipping"] || line["status"] != "on-hold" || v["status"] != "on-hold" {
		return 0, 0, false
	}
	total := int64(item) + int64(ship) + int64(tax)
	return total, int64(ship), total < 1<<53
}

func variantCost(product object, d delivery) (int, bool) {
	if product["id"] != d.Item {
		return 0, false
	}
	variants, _ := product["variants"].([]any)
	result := 0
	for _, v := range variants {
		item, _ := v.(object)
		if item["id"] != float64(d.Variant) {
			continue
		}
		cost, ok := entry.Int(item["cost"])
		if result != 0 || !ok || cost == 0 || item["is_enabled"] != true || item["is_available"] != true {
			return 0, false
		}
		result = cost
	}
	return result, result > 0
}
