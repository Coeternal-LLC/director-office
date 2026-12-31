package workspace

import (
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"time"
)

type card struct {
	Token      string `json:"issuer_ref"`
	Program    string `json:"program"`
	Instrument string `json:"instrument,omitempty"`
	Merchant   string `json:"merchant_id"`
	Descriptor string `json:"descriptor"`
	Invoice    string `json:"invoice"`
	Amount     int64  `json:"amount_cents"`
	Element    string `json:"element,omitempty"`
	Summary    string `json:"summary,omitempty"`
	Prepaid    string `json:"prepaid_only_sha256"`
	Ceiling    string `json:"settlement_ceiling_sha256"`
}

func (c card) valid(j job, f flow) bool {
	if !digest.MatchString(c.Prepaid) || !digest.MatchString(c.Ceiling) || !uuid.MatchString(j.Account) || !uuid.MatchString(c.Program) || !opaque.MatchString(c.Merchant) || !opaque.MatchString(c.Invoice) || c.Descriptor == "" || c.Amount < 1 || c.Amount >= 1<<53 {
		return false
	}
	if j.Operation == "issue-card" {
		return c.Instrument == ""
	}
	if !uuid.MatchString(c.Instrument) {
		return false
	}
	if j.Operation != "checkout" {
		return true
	}
	return opaque.MatchString(c.Element) && f.Offer != nil && f.Offer.Base == j.Maximum && c.Amount == j.Maximum && c.Summary == fmt.Sprintf("%s | %s | USD %d.%02d | Pay once, no renewal", c.Descriptor, c.Invoice, c.Amount/100, c.Amount%100)
}
func (c card) placeholders() map[string]string {
	return map[string]string{"pan": "0000000000000000", "exp_month": "01", "exp_year": "2099", "cvv": "000"}
}
func (v vendor) issuer(method, path string, data any) (object, error) {
	return v.json(method, "https://api.lithic.com/v1/"+path, v.Secrets[v.Card.Token], data)
}
func (v vendor) instrument(r object, state string) bool {
	c := v.Card
	return uuid.MatchString(str(r["token"])) && (c.Instrument == "" || r["token"] == c.Instrument) && r["account_token"] == v.Account && r["card_program_token"] == c.Program && r["type"] == "SINGLE_USE" && r["state"] == state && r["spend_limit"] == float64(c.Amount) && r["spend_limit_duration"] == "TRANSACTION" && r["cardholder_currency"] == "USD"
}
func (v vendor) closeCard() bool {
	path := "cards/" + v.Card.Instrument
	r, e := v.issuer("GET", path, nil)
	if e != nil {
		return false
	}
	if !v.instrument(r, "CLOSED") {
		if !v.instrument(r, "OPEN") && !v.instrument(r, "PAUSED") {
			return false
		}
		r, e = v.issuer("PATCH", path, object{"state": "CLOSED"})
		if e != nil || !v.instrument(r, "CLOSED") {
			return false
		}
		r, e = v.issuer("GET", path, nil)
	}
	return e == nil && v.instrument(r, "CLOSED")
}
func (v vendor) observeCard() (any, error) {
	c := v.Card
	if v.Operation == "issue-card" {
		r, e := v.issuer("POST", "cards", object{"account_token": v.Account, "card_program_token": c.Program, "state": "PAUSED", "type": "SINGLE_USE", "spend_limit": c.Amount, "spend_limit_duration": "TRANSACTION", "memo": "Spirit " + v.id[:24]})
		if e != nil || !v.instrument(r, "PAUSED") {
			return nil, uncertain
		}
		// The handle is available only to the private operator. If creation goes
		// unconfirmed, the idempotency key and memo identify an inert instrument.
		return object{"instrument": r["token"], "state": "PAUSED"}, nil
	}
	if v.Operation == "close-card" {
		if !v.closeCard() {
			return v.unconfirmedClosure()
		}
		return object{"closed": true}, nil
	}
	r, e := v.issuer("GET", "cards/"+c.Instrument, nil)
	if e != nil || !v.instrument(r, "CLOSED") {
		return nil, uncertain
	}
	r, e = v.issuer("GET", "transactions?card_token="+c.Instrument, nil)
	rows := array(r["data"])
	if e != nil || r["has_more"] != false || len(rows) != 1 {
		return nil, uncertain
	}
	row := obj(rows[0])
	merchant := obj(row["merchant"])
	amount := float64(c.Amount)
	if !uuid.MatchString(str(row["token"])) || row["account_token"] != v.Account || row["card_token"] != c.Instrument || merchant["acceptor_id"] != c.Merchant || merchant["descriptor"] != c.Descriptor || row["merchant_currency"] != "USD" || obj(obj(row["amounts"])["cardholder"])["currency"] != "USD" || row["amount"] != amount || row["authorization_amount"] != amount || !(row["status"] == "SETTLED" && row["settled_amount"] == amount || row["status"] == "PENDING" && row["settled_amount"] == float64(0)) {
		return nil, uncertain
	}
	return object{"status": row["status"], "transaction_sha256": hash(str(row["token"])), "observation_sha256": fingerprint(row), "amount_cents": c.Amount}, nil
}

func (v vendor) unconfirmedClosure() (any, error) {
	return object{"urgent": "card closure unconfirmed", "instrument": v.Card.Instrument, "id": v.id}, uncertain
}

var numeric = regexp.MustCompile("^[0-9]+$")

func (v vendor) purchaseCard(auth string, body url.Values) (any, error) {
	c := v.Card
	path := "cards/" + c.Instrument
	r, e := v.issuer("GET", path, nil)
	if e != nil || !v.instrument(r, "PAUSED") || time.Now().Unix()+300 < v.Expires {
		return nil, uncertain
	}
	for k, bounds := range map[string][2]int{"pan": {13, 19}, "cvv": {3, 4}, "exp_month": {2, 2}, "exp_year": {4, 4}} {
		val := str(r[k])
		if len(val) < bounds[0] || len(val) > bounds[1] || !numeric.MatchString(val) {
			return nil, uncertain
		}
		body.Set(k, val)
	}
	month, _ := strconv.Atoi(body.Get("exp_month"))
	year, _ := strconv.Atoi(body.Get("exp_year"))
	if month < 1 || month > 12 || time.Date(year, time.Month(month)+1, 1, 0, 0, 0, 0, time.UTC).Before(time.Now()) {
		return nil, uncertain
	}
	v.minimum, v.dispatched = openingWindow, false
	r, e = v.issuer("PATCH", path, object{"state": "OPEN"})
	if !v.dispatched {
		return nil, uncertain
	}
	v.minimum = openingWindow - requestTimeout
	var reply response
	opened := e == nil && v.instrument(r, "OPEN")
	if opened {
		reply, e = v.exchange("POST", v.Submit, auth, "application/x-www-form-urlencoded", []byte(body.Encode()))
	}
	cleanup, cancel := v.session.cleanup("https://api.lithic.com/v1/"+path, v.Secrets[c.Token])
	defer cancel()
	v.session = cleanup
	// The exact paused instrument was verified immediately before OPEN.
	// Do not let a fresh preflight read block the closing write. Only the
	// independent readback confirms closure, including after a lost reply.
	_, _ = v.issuer("PATCH", path, object{"state": "CLOSED"})
	observed, readErr := v.issuer("GET", path, nil)
	if readErr != nil || !v.instrument(observed, "CLOSED") {
		// Archive receives the outstanding obligation even though the public
		// result must stay unknown. Do not include card data or the issuer key.
		return v.unconfirmedClosure()
	}
	if !opened {
		return nil, uncertain
	}
	receipt, err := v.confirm(reply, e)
	if err != nil || receipt["merchant_id"] != c.Merchant || receipt["invoice"] != c.Invoice || receipt["card_saved"] != false || receipt["payment_mode"] != "one_time" || len(reply.headers.Values("Set-Cookie")) != 0 {
		return nil, uncertain
	}
	return object{"closed": true, "receipt_sha256": hash(str(receipt["receipt"])), "settlement": "unverified", "amount_cents": c.Amount}, nil
}
