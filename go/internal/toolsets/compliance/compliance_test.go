package compliance

import (
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/tools"
)

func TestCalendarSettingsAndBinding(t *testing.T) {
	env := func(v string) tools.Env {
		return func(key string) string {
			if key == "COMPLIANCE" {
				return v
			}
			return ""
		}
	}
	for _, v := range []string{"", "off"} {
		if ts, why, err := New(env(v)); ts != nil || why == "" || err != nil {
			t.Fatalf("unexpected setting %q", v)
		}
	}
	if _, _, err := New(env("yes")); err == nil {
		t.Fatal("unknown setting accepted")
	}
	on, _, err := New(env("on"))
	if err != nil {
		t.Fatal(err)
	}
	ts := on.(*Toolset)
	call := tools.Call{Name: "add_obligation", IdempotencyKey: "logged-intent"}
	if _, err := ts.Run(call); err == nil {
		t.Fatal("ran without the core")
	}
	var called int
	ts.UseCalendar(func(intent string) (map[string]any, error) {
		called++
		if intent != "logged-intent" {
			t.Fatal("wrong intent")
		}
		return map[string]any{"ok": true}, nil
	})
	for _, bad := range []tools.Call{{Name: "list_obligations"}, {Name: "record_proof", IdempotencyKey: "logged-intent"},
		{Name: "add_obligation", IdempotencyKey: "logged-intent", Limits: map[string]any{"unhandled": true}}} {
		if _, err := ts.Run(bad); err == nil {
			t.Fatal("allowed unsupported call")
		}
	}
	if _, err := ts.Run(call); err != nil || called != 1 {
		t.Fatalf("calls=%d, err=%v", called, err)
	}
}
