package stripe

import "net/url"

// Invoice fixes one existing test customer, one authorized price and
// exact tax-inclusive total. No email or out-of-band marking is supported.
type Invoice struct {
	Account, Order, Terms, Customer, Price, Product string
	Subtotal, Total                                 int64
}
type Bill struct {
	ID      string `json:"id"`
	Stage   string `json:"stage"`
	Link    string `json:"hosted_url,omitempty"`
	Payment string `json:"payment_intent,omitempty"`
}

func one(v any) object {
	list, _ := v.(object)
	rows, _ := list["data"].([]any)
	if list["has_more"] != false || len(rows) != 1 {
		return nil
	}
	only, _ := rows[0].(object)
	return only
}
func (q Invoice) matches(v object, id string) bool {
	m, _ := v["metadata"].(object)
	tax, _ := v["automatic_tax"].(object)
	line := one(v["lines"])
	price, _ := line["pricing"].(object)
	details, _ := price["price_details"].(object)
	return v["id"] == id && v["livemode"] == false && v["customer"] == q.Customer && m["order_id"] == q.Order && m["form"] == q.Terms &&
		v["collection_method"] == "send_invoice" && v["currency"] == "usd" && v["subtotal"] == float64(q.Subtotal) && v["total"] == float64(q.Total) && tax["enabled"] == true && tax["status"] == "complete" &&
		line["quantity"] == float64(1) && details["price"] == q.Price && details["product"] == q.Product && line["amount"] == v["subtotal"]
}
func (c *Client) Bill(q Invoice, id, ref string, check func() error) (Bill, error) {
	if q.Order == "" || q.Terms == "" || q.Subtotal < 50 || q.Total < q.Subtotal || q.Total > 99999999 || !validID(q.Customer, "cus_") || !validID(q.Price, "price_") || !validID(q.Product, "prod_") {
		return Bill{}, mismatch
	}
	enabled, err := c.account(q.Account)
	if err != nil {
		return Bill{}, mismatch
	}
	var v object
	if id == "" {
		if !enabled || ref == "" || check == nil {
			return Bill{}, mismatch
		}
		p, err := c.get("prices/" + q.Price)
		if err != nil || p["id"] != q.Price || p["product"] != q.Product || p["active"] != true || p["livemode"] != false || p["type"] != "one_time" || p["unit_amount"] != float64(q.Subtotal) || p["currency"] != "usd" {
			return Bill{}, mismatch
		}
		post := func(step, path string, data url.Values) object {
			var value object
			if check() != nil || c.do("POST", "/v1/"+path, data, "invoice-"+ref+"-"+step, &value) != nil {
				return nil
			}
			return value
		}
		draft := post("draft", "invoices", url.Values{"customer": {q.Customer}, "auto_advance": {"false"}, "collection_method": {"send_invoice"}, "days_until_due": {"14"}, "pending_invoice_items_behavior": {"exclude"}, "automatic_tax[enabled]": {"true"}, "metadata[order_id]": {q.Order}, "metadata[form]": {q.Terms}})
		id, _ = draft["id"].(string)
		if !validID(id, "in_") || draft["customer"] != q.Customer || draft["livemode"] != false || draft["status"] != "draft" || draft["auto_advance"] != false || !hasOrder(draft, q.Order) {
			return Bill{}, mismatch
		}
		line := post("line", "invoiceitems", url.Values{"invoice": {id}, "customer": {q.Customer}, "pricing[price]": {q.Price}, "quantity": {"1"}, "discountable": {"false"}})
		if line["livemode"] != false || line["invoice"] != id || line["amount"] != float64(q.Subtotal) || line["currency"] != "usd" {
			return Bill{}, mismatch
		}
		current, e := c.get("invoices/" + id)
		if e != nil || !q.matches(current, id) || current["auto_advance"] != false || current["status"] != "draft" {
			return Bill{}, mismatch
		}
		v = post("final", "invoices/"+id+"/finalize", url.Values{"auto_advance": {"false"}})
		if v["status"] != "open" {
			return Bill{}, mismatch
		}
	} else {
		if !validID(id, "in_") {
			return Bill{}, mismatch
		}
		v, err = c.get("invoices/" + id)
	}
	if err != nil || !q.matches(v, id) {
		return Bill{}, mismatch
	}
	if v["status"] == "open" && enabled && v["amount_due"] == v["total"] && v["amount_remaining"] == v["total"] && v["amount_paid"] == float64(0) {
		link, _ := v["hosted_invoice_url"].(string)
		u, err := url.Parse(link)
		if err != nil || u.User != nil || u.Scheme != "https" || u.Host != "invoice.stripe.com" || u.Path == "" {
			return Bill{}, mismatch
		}
		return Bill{ID: id, Stage: "open", Link: link}, nil
	}
	if v["status"] != "paid" || v["amount_remaining"] != float64(0) || v["amount_paid"] != v["total"] {
		return Bill{}, mismatch
	}
	rows, err := c.get("invoice_payments?invoice=" + id + "&limit=2")
	paid := one(rows)
	via, _ := paid["payment"].(object)
	pi, _ := via["payment_intent"].(string)
	if err != nil || paid["status"] != "paid" || paid["invoice"] != id || paid["livemode"] != false || paid["currency"] != "usd" || paid["amount_paid"] != v["total"] || via["type"] != "payment_intent" {
		return Bill{}, mismatch
	}
	// Stripe-created invoice intents need not inherit invoice metadata.
	// The unique invoice payment above is the binding for this path.
	stage, err := c.captured(Charge{Intent: pi, Cents: q.Total}, enabled)
	if err != nil {
		return Bill{}, mismatch
	}
	return Bill{ID: id, Stage: stage, Payment: pi}, nil
}
