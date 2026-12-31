package action

import (
	"context"
	"encoding/json"
	"testing"
)

func TestDispatchChecksBothSidesOfIPC(t *testing.T) {
	const request = `{"mode":"reserve","input":{},"adapter":"example","proof":{}}`
	for _, scenario := range []string{"normal", "withdraw", "cancel", "lost", "lost-finish"} {
		ctx, cancel := context.WithCancel(t.Context())
		permitted := true
		attempts, calls := 0, 0
		call := func(_ string, raw, out any) error {
			calls++
			switch raw.(object)["mode"] {
			case "reserve":
				return json.Unmarshal([]byte(`{"permitted":true,"expires":1234,"id":"one","seq":1}`), out)
			case "check":
				switch scenario {
				case "withdraw":
					permitted = false
				case "cancel":
					cancel()
				}
			case "finish", "withhold":
				if scenario == "lost-finish" {
					return context.DeadlineExceeded
				}
			default:
				t.Fatal("unexpected request")
			}
			return nil
		}
		handler := func(ctx context.Context, _ json.RawMessage, run Run) (any, error) {
			send := func(id string) (any, error) {
				if Expiry(ctx) != 1234 {
					t.Fatal("missing expiry")
				}
				attempts++
				if scenario == "lost" {
					return nil, context.DeadlineExceeded
				}
				return "receipt", nil
			}
			p := Plan{Payload: "private", Capability: "1.3"}
			result, err := run(p, send)
			if Expiry(ctx) != 0 {
				t.Fatal("stale expiry")
			}
			if _, e := run(p, send); e == nil {
				t.Fatal("second dispatch")
			}
			return result, err
		}
		run := func(b string) (any, error) {
			return Execute(ctx, []byte(b), map[string]Handler{"example": handler}, call, func(string) bool { return permitted })
		}
		for _, bad := range []string{`{"mode":"reserve","mode":"prepare","adapter":"example","input":{}}`, `{"mode":"prepare","Mode":"reserve","adapter":"example","input":{},"proof":{}}`} {
			if _, err := run(bad); err == nil || calls != 0 {
				t.Fatal("ambiguous command")
			}
		}
		v, err := run(request)
		cancel()
		state := map[string]string{"normal": "recorded", "withdraw": "withheld", "cancel": "withheld", "lost": "unknown", "lost-finish": "reconcile"}[scenario]
		if err != nil || v.(object)["state"] != state || attempts > 1 || (attempts == 0) != (scenario == "withdraw" || scenario == "cancel") {
			t.Fatal(scenario, err, v, attempts)
		}
	}
}

func TestStopBeforePrivateReads(t *testing.T) {
	h := func(context.Context, json.RawMessage, Run) (any, error) {
		t.Fatal("adapter ran under stop")
		return nil, nil
	}
	for _, op := range []string{"custody", "settlement"} {
		req := `{"mode":"prepare","adapter":"obligations","input":{"op":"` + op + `"}}`
		_, err := Execute(t.Context(), []byte(req), map[string]Handler{"obligations": h},
			func(string, any, any) error { return denied }, func(c string) bool { return c == "8.7" && op == "custody" })
		if err == nil {
			t.Fatal(op)
		}
	}
}
