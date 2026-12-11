package approval

import (
	"testing"

	"github.com/Coeternal-LLC/director-office/internal/entry"
)

func TestDecision(t *testing.T) {
	for content, want := range map[string]string{
		"Reasons.\nDECISION: authorize": "authorize",
		"**DECISION: Authorize.**":      "authorize",
		"`DECISION: decline`":           "decline",
		"DECISION: Yes — subject to X":  "yes — subject to x",
		"authorize":                     "",
	} {
		if got := Decision(entry.Entry{"output": map[string]any{"content": content}}); got != want {
			t.Errorf("%q: got %q, want %q", content, got, want)
		}
	}
}

func TestMatch(t *testing.T) {
	prop := map[string]any{"n": 3.0, "ids": []any{1.0, 2.0}, "s": "a"}
	if d := Match(prop, map[string]any{"n": int64(3), "ids": []any{2.0, 1.0}, "s": " a "}, []string{"n", "ids", "s", "absent"}, "ids"); d != nil {
		t.Fatal(d)
	}
	if d := Match(prop, map[string]any{"n": 3.0, "ids": []any{2.0, 1.0}, "s": "a"}, []string{"ids"}); len(d) != 1 {
		t.Fatal("order matters for a list that is not a set:", d)
	}
	if d := Match(prop, map[string]any{"n": 3.0, "ids": []any{1.0, 2.0, 2.0}, "s": "a", "x": 1.0}, []string{"n", "ids", "s", "x"}, "ids"); len(d) != 2 {
		t.Fatal(d)
	}
}
