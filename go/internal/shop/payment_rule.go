package shop

// # The payment rule
//
// This file is the shop's payment rule, written once for both readers: buyers see the text
// below on every listing and order, and the office's payment watcher (go/internal/office/shop.go,
// Shop.Watch) reads ExpiryGrace from here. Changing what the shop does means changing this
// file, and the tests in payment_rule_test.go fail if the text and the code disagree.
//
// The rule has three parts, one per state an order address can be in.
//
//  1. Open. An order is placed with a deadline, expires_at, which is SHOP_ORDER_TTL after
//     placement by the office's clock. The office being down does not move the deadline.
//  2. Past the deadline, not yet expired. The office records an order as expired only once its
//     payment scan has caught up to the latest confirmed block and more than ExpiryGrace has
//     passed since the deadline. Each scan checks for full payment before it checks the
//     deadline, so a full payment found by then is honored even if it was sent late. After an
//     outage the office scans the blocks it missed first, so a payment made during the outage
//     is found before the order can expire.
//  3. Expired. Once an order is recorded as expired the office stops watching its address.
//     Anything sent there afterwards is not credited, not swept into the treasury (see
//     go/internal/office/sweep.go), and not refunded.
//
// What buyers are told follows these parts in order.

import (
	"strings"
	"time"
)

// ExpiryGrace is how long past an order's deadline the office waits before it may record the
// order as expired. It covers payments sent just before the deadline that are still confirming.
const ExpiryGrace = time.Minute

// PartialWait limits the extra time for an unmatched partial balance.
// A full unmatched balance keeps the order on hold until reconciled.
const PartialWait = 10 * time.Minute

// PaymentRuleClauses is the rule as buyers read it, one clause per part above.
var PaymentRuleClauses = []string{
	"Pay the exact amount to this order's address before its deadline. The shop being down does not extend the deadline.",
	"A full payment sent after the deadline is still honored if the shop finds it before marking the order expired, which it does about " +
		graceWords(ExpiryGrace) + " after the deadline at the earliest. An unmatched balance can delay expiry for ten more minutes or, for a full balance, until reconciliation. Only confirmed transfers count.",
	"Once an order shows as expired, its address is no longer watched. Anything sent there afterwards is not credited, not returned and cannot be recovered. Check the order's status before you pay.",
}

// PaymentRule is the whole rule as one text, as printed on listings and orders.
func PaymentRule() string { return strings.Join(PaymentRuleClauses, " ") }

// graceWords spells a whole number of minutes for the rule text.
func graceWords(d time.Duration) string {
	words := []string{"", "one", "two", "three", "four", "five"}
	m := int(d / time.Minute)
	if d%time.Minute != 0 || m < 1 || m >= len(words) {
		panic("shop: ExpiryGrace must be one to five whole minutes, or graceWords must learn to spell it")
	}
	if m == 1 {
		return "one minute"
	}
	return words[m] + " minutes"
}
