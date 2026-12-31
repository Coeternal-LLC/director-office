// Package merchant runs individually reviewed effects through the Office
// authority. Only the reserved callback can send a request to a supplier.
package merchant

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"

	"github.com/Coeternal-LLC/director-office/go/internal/action"
	"github.com/Coeternal-LLC/director-office/go/internal/core"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/printify"
	"github.com/Coeternal-LLC/director-office/go/internal/stripe"
)

type object = map[string]any

var (
	denied    = errors.New("merchant request unavailable")
	uncertain = errors.New("merchant result uncertain, inspect before any further action")
	slug      = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
	orderID   = regexp.MustCompile(`^[a-f0-9]{32}$`)
	digest    = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

type service struct {
	evalTerms string
	studio    *studio
	call      action.Call
	printer   *printify.Client
	processor *stripe.Client
	account   string
}

func New(env func(string) string, client *core.Client) (action.Handler, error) {
	s := &service{}
	if client != nil {
		s.call = client.Call
	}
	var err error
	s.studio, err = openStudio(env)
	if err != nil {
		return nil, denied
	}
	token, shop := env("MERCHANT_PRINTIFY_TOKEN"), env("MERCHANT_PRINTIFY_SHOP")
	if token != "" || shop != "" {
		if env("PRINTIFY_API_TOKEN") != "" || env("CARDS_PRINT") == "printify" || !slug.MatchString(shop) || token == "" || strings.ContainsAny(token, " \t\r\n") {
			return nil, denied
		}
		s.printer, err = printify.New(printify.Base, token, shop)
		if err != nil {
			return nil, denied
		}
	}
	key, account, seller := env("MERCHANT_STRIPE_KEY"), env("MERCHANT_STRIPE_ACCOUNT"), env("MERCHANT_STRIPE_SELLER")
	if key != "" || account != "" || seller != "" {
		if seller != "spirit" || !slug.MatchString(account) || !strings.HasPrefix(account, "acct_") || !strings.HasPrefix(key, "rk_test_") || key == env("STRIPE_SECRET_KEY") || key == env("COUNTER_STRIPE_KEY") {
			return nil, denied
		}
		s.processor, err = stripe.New(key)
		if err != nil {
			return nil, denied
		}
		s.account = account
	}
	s.evalTerms = env("MERCHANT_EVAL_TERMS_SHA256")
	if s.evalTerms != "" && (s.processor == nil || !digest.MatchString(s.evalTerms)) {
		return nil, denied
	}
	if s.studio == nil && s.printer == nil && s.processor == nil && env("COMMERCE_FILE") == "" {
		return nil, nil
	}
	return s.handle, nil
}

func exact(raw json.RawMessage, v any) bool { return jcs.Exact(raw, v) == nil }

func (s *service) handle(ctx context.Context, input json.RawMessage, run action.Run) (any, error) {
	var route struct{ Action string }
	if ctx.Err() != nil || run == nil || json.Unmarshal(input, &route) != nil {
		return nil, denied
	}
	switch route.Action {
	case "quote", "place", "inspect", "cancel", "release":
		return s.print(ctx, input, run)
	case "refund", "refund-status":
		return s.refund(ctx, input, run)
	case "generate", "preview", "designs":
		return s.studio.art(ctx, input, run)
	case "catalog", "mockups":
		return s.catalog(ctx, input, run)
	case "make_product":
		return s.product(ctx, input, run)
	case "invoice", "invoice-status":
		return s.invoice(ctx, input, run)
	case "grade_transcript":
		return s.evaluate(ctx, input, run)
	case "export":
		var q struct {
			Action string `json:"action"`
			Order  string `json:"order_id"`
			Nonce  string `json:"nonce"`
		}
		if s.call == nil || !exact(input, &q) || !slug.MatchString(q.Nonce) || !orderID.MatchString(q.Order) {
			return nil, denied
		}
		k, _ := jcs.Hash([]string{"coeternal/receipt-export/v1", q.Order, q.Nonce})
		return run(action.Plan{Key: k, Capability: "1.5", Company: "spirit", Operation: "sealed_export", Account: "storefront", Payload: q}, func(string) (any, error) {
			var record object
			err := s.call("commerce", object{"op": "receipt", "order_id": q.Order}, &record)
			return record, err
		})
	}
	return nil, denied
}
