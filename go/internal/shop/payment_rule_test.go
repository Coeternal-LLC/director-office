package shop

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// The rule as buyers see it. If this output changes, the rule changed: say so in the change.
func ExamplePaymentRule() {
	for _, c := range PaymentRuleClauses {
		fmt.Println(c)
	}
	// Output:
	// Pay the exact amount to this order's address before its deadline. The shop being down does not extend the deadline.
	// A full payment sent after the deadline is still honored if the shop finds it before marking the order expired, which it does about one minute after the deadline at the earliest. An unmatched balance can delay expiry for ten more minutes or, for a full balance, until reconciliation. Only confirmed transfers count.
	// Once an order shows as expired, its address is no longer watched. Anything sent there afterwards is not credited, not returned and cannot be recovered. Check the order's status before you pay.
}

func TestPaymentRuleText(t *testing.T) {
	if got := PaymentRule(); got != strings.Join(PaymentRuleClauses, " ") || len(PaymentRuleClauses) != 3 {
		t.Fatalf("rule %q", got)
	}
	for d, want := range map[time.Duration]string{time.Minute: "one minute", 3 * time.Minute: "three minutes"} {
		if got := graceWords(d); got != want {
			t.Fatalf("graceWords(%v) = %q, want %q", d, got, want)
		}
	}
	for _, d := range []time.Duration{0, 90 * time.Second, 10 * time.Minute} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatalf("graceWords(%v) should refuse a grace it cannot spell", d)
				}
			}()
			graceWords(d)
		}()
	}
}
