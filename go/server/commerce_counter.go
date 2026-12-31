package server

import (
	"context"
	"net/http"
	"strings"

	"github.com/Coeternal-LLC/director-office/go/internal/counter"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/stripe"
	"github.com/Coeternal-LLC/director-office/go/internal/tools"
)

// counterDesk is the browser-side projection of the immutable approved form.
// It keeps no buyer, session or reservation cache. These belong to the writer.
type counterDesk struct {
	retail
	form                    counter.Form
	account, price, product string
	processor               *stripe.Client
}

func newDesk(env tools.Env, packet map[string]any) (*counterDesk, error) {
	f, ok := packet["form"].(map[string]any)
	if !ok {
		return nil, invalidCommerce
	}
	pin, err := jcs.Hash(f)
	if err != nil {
		return nil, invalidCommerce
	}
	get := func(k string) string { v, _ := f[k].(string); return v }
	cents, _ := f["amount_cents"].(float64)
	d := &counterDesk{form: counter.Form{Origin: get("origin"), Principal: get("principal"), OfferID: get("offer_id"), Title: get("title"), Terms: get("terms"), SHA256: pin, Kind: counter.Kind(get("kind")), AmountCents: uint64(cents), TestMode: f["test_mode"] == true},
		account: get("account"), price: get("price"), product: get("product")}
	if _, err := counter.NewDesk(d.form, d); err != nil || !d.form.TestMode || !strings.HasSuffix(d.form.Origin, ".test") || d.form.Principal != "Spirit" {
		return nil, invalidCommerce
	}
	key := env("COUNTER_STRIPE_KEY")
	if d.form.Kind == counter.Support {
		if !strings.HasPrefix(key, "rk_test_") || key == env("STRIPE_SECRET_KEY") || key == env("MERCHANT_STRIPE_KEY") {
			return nil, invalidCommerce
		}
		d.processor, err = stripe.New(key)
		if err != nil {
			return nil, invalidCommerce
		}
	} else if key != "" {
		return nil, invalidCommerce
	}
	return d, nil
}

func (d counterDesk) handler(b retail) (http.Handler, error) {
	d.retail = b
	flow, err := counter.NewDesk(d.form, d)
	if err != nil {
		return nil, err
	}
	return counter.New(d.form, flow)
}
func (d counterDesk) request(ctx context.Context, args map[string]any, out any) error {
	args["op"], args["form_sha256"] = "counter", d.form.SHA256
	return d.call(ctx, args, out)
}
func (d counterDesk) Fresh(ctx context.Context, pin string) error {
	if pin != d.form.SHA256 {
		return invalidCommerce
	}
	return d.request(ctx, map[string]any{"action": "fresh"}, nil)
}
func (d counterDesk) Reserve(ctx context.Context, a counter.Acceptance) (v counter.Reservation, err error) {
	if a.FormSHA256 != d.form.SHA256 {
		return v, invalidCommerce
	}
	err = d.request(ctx, map[string]any{"action": "reserve", "name": a.Name, "secret": a.Request, "agreed": a.Agreed}, &v)
	return v, err
}
func (d counterDesk) Checkout(ctx context.Context, id string) (counter.Observation, error) {
	return d.refresh(ctx, id, true)
}
func (d counterDesk) Observe(ctx context.Context, id string) (counter.Observation, error) {
	return d.refresh(ctx, id, false)
}
func (d counterDesk) refresh(ctx context.Context, id string, create bool) (counter.Observation, error) {
	var out counter.Observation
	var state struct {
		Session string
		Stage   counter.Stage
	}
	if d.processor == nil || d.request(ctx, map[string]any{"action": "session", "id": id}, &state) != nil {
		return out, invalidCommerce
	}
	q := stripe.Charge{Session: state.Session, Order: id, Cents: int64(d.form.AmountCents), Account: d.account}
	var o stripe.Observation
	var err error
	switch {
	case create && state.Stage == counter.Reserved && state.Session == "":
		o, err = d.processor.Support(q, d.price, d.product, d.form.Origin, func() error { return d.Fresh(ctx, d.form.SHA256) })
	case !create && (state.Stage == counter.Open || state.Stage == counter.Paid):
		o, err = d.processor.Observe(q)
	default:
		return out, invalidCommerce
	}
	if err != nil {
		return out, invalidCommerce
	}
	row := map[string]any{"id": id, "session": o.Session, "payment": o.Intent, "stage": o.Stage, "amount_cents": q.Cents, "account": q.Account}
	if err = d.request(ctx, map[string]any{"action": "observe", "observation": row}, nil); err != nil {
		return out, invalidCommerce
	}
	return counter.Observation{Stage: counter.Stage(o.Stage), Link: o.Link}, nil
}
