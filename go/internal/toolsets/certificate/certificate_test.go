package certificate

import (
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/tools"
)

func envOf(m map[string]string) tools.Env { return func(k string) string { return m[k] } }

func TestSettings(t *testing.T) {
	if ts, why, err := New(envOf(nil)); ts != nil || err != nil || why == "" {
		t.Fatalf("off by default: %v %q %v", ts, why, err)
	}
	if _, _, err := New(envOf(map[string]string{"SHOP": "mainnet"})); err == nil {
		t.Fatal("real money accepted")
	}
	ts, _, err := New(envOf(map[string]string{"SHOP": "testnet"}))
	if err != nil || ts == nil {
		t.Fatal(err)
	}
	if _, err := ts.Run(tools.Call{Name: "list_certificate_products"}); err == nil {
		t.Fatal("ran without the log")
	}
	if _, ok := ts.(tools.UsesLog); !ok {
		t.Fatal("does not ask for the log")
	}
}
