package shop

import (
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
)

func TestFormatUSDC(t *testing.T) {
	for units, want := range map[int64]string{1000000: "1.00", 1500000: "1.50", 1: "0.000001", 0: "0.00", 123456789: "123.456789"} {
		if got := FormatUSDC(big.NewInt(units)); got != want {
			t.Fatalf("%d: %s, want %s", units, got, want)
		}
	}
	if BaseUnits(250).String() != "2500000" {
		t.Fatal("cents to base units")
	}
}

func TestVault(t *testing.T) {
	dir := t.TempDir()
	v, err := NewVault(dir, []byte(strings.Repeat("s", 32)))
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Save("0123456789abcdef", map[string]any{"inscription": "hello"}); err != nil {
		t.Fatal(err)
	}
	if err := v.Save("0123456789abcdef", map[string]any{"inscription": "again"}); err == nil {
		t.Fatal("overwrote a record")
	}
	if err := v.Save("../escape", nil); err == nil {
		t.Fatal("path outside the vault accepted")
	}
	rec, err := v.Load("0123456789abcdef")
	if err != nil || rec["inscription"] != "hello" {
		t.Fatalf("%v %v", rec, err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "0123456789abcdef.enc"))
	if strings.Contains(string(raw), "hello") {
		t.Fatal("record stored in the clear")
	}
	raw[len(raw)-1] ^= 1
	os.WriteFile(filepath.Join(dir, "0123456789abcdef.enc"), raw, 0o600)
	if _, err := v.Load("0123456789abcdef"); err == nil {
		t.Fatal("tampered record accepted")
	}
	// Another key cannot read it, and commits differently.
	w, _ := NewVault(t.TempDir(), []byte(strings.Repeat("t", 32)))
	if v.Commit("o", "inscription", "x") == w.Commit("o", "inscription", "x") || v.Commit("o", "inscription", "x") != v.Commit("o", "inscription", "x") {
		t.Fatal("commitments")
	}
}

func TestAuthorized(t *testing.T) {
	intent := entry.Entry{"seq": 0.0, "kind": "intent", "role": "director", "input": map[string]any{"request": map[string]any{
		"context": map[string]any{ProposalKey: map[string]any{"kind": "certificate", "title": "T", "price_cents": 100.0, "max_supply": 1.0}}}}}
	res := func(content, outcome string) entry.Entry {
		return entry.Entry{"seq": 1.0, "kind": "result", "role": "director", "operation": "decide", "outcome": outcome,
			"refers_to": map[string]any{"seq": 0.0, "relation": "completes"}, "output": map[string]any{"content": content}}
	}
	if _, err := Authorized([]entry.Entry{intent, res("DECISION: authorize", "success")}, 1); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		log []entry.Entry
		seq int
	}{
		{[]entry.Entry{intent, res("DECISION: decline", "success")}, 1},
		{[]entry.Entry{intent, res("DECISION: authorize", "failure")}, 1},
		{[]entry.Entry{intent, res("DECISION: authorize", "success")}, 0},
		{[]entry.Entry{intent, res("DECISION: authorize", "success")}, 7},
	} {
		if _, err := Authorized(c.log, c.seq); err == nil {
			t.Fatalf("accepted %v at %d", c.log[1]["output"], c.seq)
		}
	}
	if p := CheckProposal(map[string]any{"title": "", "price_cents": 0.0, "max_supply": 1000.0}, 10000); len(p) != 3 {
		t.Fatalf("problems %v", p)
	}
	ok := map[string]any{"title": "T", "price_cents": 500.0, "max_supply": 1.0}
	if p := CheckProposal(ok, 500); p != nil {
		t.Fatal(p)
	}
	if len(CheckProposal(ok, 499)) != 1 || len(CheckProposal(ok, -1)) != 1 {
		t.Fatal("a price above the limit, or with no limit set, must be unsellable")
	}
}
