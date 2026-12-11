// Package bank gives the manager the company's bank account: Increase, sandbox only (the client
// refuses any other host). Settings: INCREASE_API_KEY (required), INCREASE_BASE_URL,
// BANK_TRANSFER_LIMIT_CENTS (per transfer, default 10000).
package bank

import (
	"fmt"
	"strconv"

	"github.com/Coeternal-LLC/director-office/internal/increase"
	"github.com/Coeternal-LLC/director-office/internal/tools"
)

func init() { tools.Register("bank", New) }

type Bank struct {
	Client     *increase.Client
	LimitCents int64
}

// New builds the toolset from settings; it is off without INCREASE_API_KEY.
func New(env tools.Env) (tools.Toolset, string, error) {
	key := env("INCREASE_API_KEY")
	if key == "" {
		return nil, "INCREASE_API_KEY is not set", nil
	}
	base := env("INCREASE_BASE_URL")
	if base == "" {
		base = increase.Sandbox
	}
	limit := int64(10000)
	if v := env("BANK_TRANSFER_LIMIT_CENTS"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			return nil, "", fmt.Errorf("BANK_TRANSFER_LIMIT_CENTS: want a whole number of cents")
		}
		limit = n
	}
	c, err := increase.New(base, key, nil)
	if err != nil {
		return nil, "", err
	}
	return &Bank{Client: c, LimitCents: limit}, "", nil
}

func (b *Bank) Name() string   { return "bank" }
func (b *Bank) System() string { return "Increase sandbox" }
func (b *Bank) Host() string   { return b.Client.Host() }

func (b *Bank) Notes() string {
	return fmt.Sprintf("The bank is a sandbox: it holds test money only, but treat it as if it were real. "+
		"Transfers are capped at %d cents per call; do not split a transfer to get around the cap.", b.LimitCents)
}

func (b *Bank) Specs() []tools.Spec {
	specs := []tools.Spec{
		{Name: "list_accounts", Description: "List the company's bank accounts (Increase sandbox).", Operation: "read"},
		{Name: "get_balance", Description: "Current and available balance of one account, in cents.", Operation: "read",
			Params: map[string]any{"account_id": tools.String("Account id, like account_...")}, Required: []string{"account_id"}},
		{Name: "list_transactions", Description: "Recent transactions on one account, newest first; amounts in cents.",
			Operation: "read", Params: map[string]any{"account_id": tools.String("Account id"),
				"limit": tools.Integer("1 to 50, default 20")}, Required: []string{"account_id"}},
		{Name: "transfer", Operation: "transfer",
			Description: fmt.Sprintf("Move money between two of the company's own accounts. Amount in cents, at most %d per transfer.", b.LimitCents),
			Params: map[string]any{"from_account_id": tools.String("Source account id"),
				"to_account_id": tools.String("Destination account id"), "amount_cents": tools.Integer("Amount in cents"),
				"description": tools.String("What the transfer is for, 1 to 200 characters")},
			Required: []string{"from_account_id", "to_account_id", "amount_cents", "description"}},
	}
	if b.LimitCents == 0 {
		return specs[:3]
	}
	return specs
}

func (b *Bank) Run(c tools.Call) (tools.Result, error) {
	a := c.Args
	var out any
	var err error
	switch c.Name {
	case "list_accounts":
		out, err = b.Client.Accounts()
	case "get_balance":
		out, err = b.Client.Balance(tools.Str(a, "account_id"))
	case "list_transactions":
		n, _ := tools.Int(a, "limit")
		out, err = b.Client.Transactions(tools.Str(a, "account_id"), int(n))
	case "transfer":
		amt, ok := tools.Int(a, "amount_cents")
		if !ok || amt <= 0 {
			return tools.Result{}, fmt.Errorf("amount_cents must be a positive whole number")
		}
		if amt > b.LimitCents {
			return tools.Result{}, fmt.Errorf("amount_cents %d is over the per-transfer limit of %d", amt, b.LimitCents)
		}
		d := tools.Str(a, "description")
		if d == "" || len(d) > 200 {
			return tools.Result{}, fmt.Errorf("description must be 1 to 200 characters")
		}
		out, err = b.Client.Transfer(tools.Str(a, "from_account_id"), tools.Str(a, "to_account_id"), amt, d, c.IdempotencyKey)
		if err == nil {
			return tools.Result{Output: out, Amount: fmt.Sprintf("%.2f USD (sandbox)", float64(amt)/100)}, nil
		}
	default:
		return tools.Result{}, fmt.Errorf("no such tool %q", c.Name)
	}
	return tools.Result{Output: out}, err
}
