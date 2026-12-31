package stripe

import (
	"errors"
	"net/url"
	"strconv"
)

type object = map[string]any

var mismatch = errors.New("Stripe evidence is incomplete or inconsistent")

// One exact test charge. Account and order are assigned, never taken
// from a return URL, browser, webhook or expanded provider response.
type Charge struct {
	Account, Order, Session, Intent string
	Cents                           int64
}

type Observation struct{ Session, Intent, Stage, Link string }

func (c *Client) get(path string) (object, error) {
	var v object
	if err := c.do("GET", "/v1/"+path, nil, "", &v); err != nil {
		return nil, err
	}
	return v, nil
}
func (c *Client) account(id string) (bool, error) {
	v, err := c.get("account")
	if err != nil || !validID(id, "acct_") || v["id"] != id {
		return false, mismatch
	}
	return v["charges_enabled"] == true && v["payouts_enabled"] == true, nil
}
func hasOrder(v object, id string) bool {
	meta, _ := v["metadata"].(object)
	return meta["order_id"] == id
}

// Support starts only the authorized one-time price, with no customer
// supplied success URL, address disclosure, adjustable quantity or renewal.
func (c *Client) Support(q Charge, price, product, origin string, check func() error) (Observation, error) {
	enabled, err := c.account(q.Account)
	u, e := url.Parse(origin)
	if !enabled || err != nil || e != nil || u.Host == "" || origin != "https://"+u.Host || !validID(price, "price_") || !validID(product, "prod_") || q.Order == "" || q.Cents < 50 || q.Cents > 99999999 {
		return Observation{}, mismatch
	}
	p, err := c.get("prices/" + price)
	if err != nil || p["id"] != price || p["product"] != product || p["active"] != true || p["livemode"] != false || p["type"] != "one_time" || p["unit_amount"] != float64(q.Cents) || p["currency"] != "usd" {
		return Observation{}, mismatch
	}
	f := url.Values{"mode": {"payment"}, "line_items[0][price]": {price}, "line_items[0][quantity]": {"1"}, "success_url": {origin + "/return"}, "cancel_url": {origin + "/return"}, "client_reference_id": {q.Order}, "metadata[order_id]": {q.Order}, "payment_intent_data[metadata][order_id]": {q.Order}}
	if check == nil || check() != nil {
		return Observation{}, mismatch
	}
	var v object
	if err = c.do("POST", "/v1/checkout/sessions", f, "support-"+q.Order, &v); err != nil {
		return Observation{}, err
	}
	q.Session, _ = v["id"].(string)
	return c.inspect(q, v, true)
}

func (c *Client) Observe(q Charge) (Observation, error) {
	enabled, err := c.account(q.Account)
	if err != nil || !validID(q.Session, "cs_test_") {
		return Observation{}, mismatch
	}
	v, err := c.get("checkout/sessions/" + q.Session)
	if err != nil {
		return Observation{}, mismatch
	}
	return c.inspect(q, v, enabled)
}
func (c *Client) inspect(q Charge, v object, enabled bool) (Observation, error) {
	if !validID(q.Session, "cs_test_") || v["id"] != q.Session || v["livemode"] != false || v["mode"] != "payment" || !hasOrder(v, q.Order) || v["client_reference_id"] != q.Order ||
		q.Order == "" || q.Cents < 1 || q.Cents > 99999999 || v["currency"] != "usd" || v["amount_total"] != float64(q.Cents) {
		return Observation{}, mismatch
	}
	if intent, present := v["payment_intent"]; v["status"] == "expired" && v["payment_status"] == "unpaid" && present && intent == nil && q.Intent == "" {
		return Observation{Session: q.Session, Stage: "expired"}, nil
	}
	if v["status"] == "open" && v["payment_status"] == "unpaid" && enabled && q.Intent == "" {
		link, _ := v["url"].(string)
		u, err := url.Parse(link)
		if err == nil && u.Scheme == "https" && u.Host == "checkout.stripe.com" && u.User == nil && u.Path != "" {
			return Observation{Session: q.Session, Stage: "open", Link: link}, nil
		}
	}
	pi, _ := v["payment_intent"].(string)
	if v["status"] != "complete" || v["payment_status"] != "paid" || !validID(pi, "pi_") || q.Intent != "" && pi != q.Intent {
		return Observation{}, mismatch
	}
	q.Intent = pi
	stage, err := c.captured(q, enabled)
	if err != nil {
		return Observation{}, err
	}
	return Observation{Session: q.Session, Intent: q.Intent, Stage: stage}, nil
}
func (c *Client) captured(q Charge, enabled bool) (string, error) {
	if !validID(q.Intent, "pi_") {
		return "", mismatch
	}
	intent, err := c.get("payment_intents/" + q.Intent)
	charge, _ := intent["latest_charge"].(string)
	if err != nil || intent["id"] != q.Intent || intent["status"] != "succeeded" || intent["livemode"] != false || q.Order != "" && !hasOrder(intent, q.Order) || intent["currency"] != "usd" ||
		intent["amount"] != float64(q.Cents) || intent["amount_received"] != float64(q.Cents) || !validID(charge, "ch_") {
		return "", mismatch
	}
	v, err := c.get("charges/" + charge)
	if err != nil || v["id"] != charge || v["payment_intent"] != q.Intent || v["status"] != "succeeded" || v["livemode"] != false || v["captured"] != true || v["paid"] != true ||
		v["currency"] != "usd" || v["amount"] != float64(q.Cents) || v["amount_captured"] != float64(q.Cents) {
		return "", mismatch
	}
	if v["disputed"] == true {
		return "disputed", nil
	}
	if v["disputed"] != false {
		return "", mismatch
	}
	if v["refunded"] == true && v["amount_refunded"] == float64(q.Cents) {
		return "refunded", nil
	}
	if !enabled || v["refunded"] != false || v["amount_refunded"] != float64(0) {
		return "", mismatch
	}
	return "paid", nil
}

// Refund never accepts a destination. Resolve ambiguous responses by
// looking up the original payment and exact refund reference, never by POST.
func (c *Client) Refund(q Charge, ref string, submit bool, check func() error) (string, string, error) {
	if !validID(q.Intent, "pi_") || ref == "" {
		return "", "", mismatch
	}
	o, err := c.Observe(q)
	if err != nil || o.Stage != "paid" && (submit || o.Stage != "refunded") {
		return "", "", mismatch
	}
	history, err := c.get("refunds?limit=2&payment_intent=" + q.Intent)
	rows, ok := history["data"].([]any)
	if err != nil || !ok || history["has_more"] != false {
		return "", "", mismatch
	}
	var v object
	if submit {
		if len(rows) != 0 || check == nil || check() != nil {
			return "", "", mismatch
		}
		f := url.Values{"payment_intent": {q.Intent}, "amount": {strconv.FormatInt(q.Cents, 10)}, "metadata[office_ref]": {ref}}
		if err := c.do("POST", "/v1/refunds", f, "refund-"+ref, &v); err != nil {
			return "", "", mismatch
		}
	} else if len(rows) == 1 {
		v, _ = rows[0].(object)
	}
	id, _ := v["id"].(string)
	meta, _ := v["metadata"].(object)
	stage, _ := v["status"].(string)
	if !validID(id, "re_") || v["payment_intent"] != q.Intent || v["currency"] != "usd" || v["amount"] != float64(q.Cents) || meta["office_ref"] != ref ||
		stage != "succeeded" && stage != "pending" || !submit && (stage == "succeeded") != (o.Stage == "refunded") {
		return "", "", mismatch
	}
	return id, stage, nil
}
