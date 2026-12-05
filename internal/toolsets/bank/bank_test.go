package bank

import (
	"strings"
	"testing"

	"github.com/Coeternal-LLC/director-office/internal/tools"
)

func envOf(m map[string]string) tools.Env { return func(k string) string { return m[k] } }

func TestSettings(t *testing.T) {
	if ts, why, err := New(envOf(nil)); ts != nil || err != nil || why == "" {
		t.Fatalf("off without a key: %v %q %v", ts, why, err)
	}
	if _, _, err := New(envOf(map[string]string{"INCREASE_API_KEY": "k", "BANK_TRANSFER_LIMIT_CENTS": "lots"})); err == nil {
		t.Fatal("bad limit accepted")
	}
	if _, _, err := New(envOf(map[string]string{"INCREASE_API_KEY": "k", "INCREASE_BASE_URL": "https://api.increase.com"})); err == nil {
		t.Fatal("production Increase accepted")
	}
	ts, _, err := New(envOf(map[string]string{"INCREASE_API_KEY": "k", "BANK_TRANSFER_LIMIT_CENTS": "500"}))
	if err != nil || ts.(*Bank).LimitCents != 500 || ts.Host() != "sandbox.increase.com" {
		t.Fatalf("%v %v", ts, err)
	}
	// Refused before any request is made.
	if _, err := ts.Run(tools.Call{Name: "transfer", Args: map[string]any{"amount_cents": 501.0, "description": "x"}}); err == nil ||
		!strings.Contains(err.Error(), "limit") {
		t.Fatalf("over the cap: %v", err)
	}
	if _, err := ts.Run(tools.Call{Name: "transfer", Args: map[string]any{"amount_cents": 1.5, "description": "x"}}); err == nil {
		t.Fatal("fractional cents accepted")
	}
	if _, err := ts.Run(tools.Call{Name: "nope"}); err == nil {
		t.Fatal("unknown tool accepted")
	}
}
