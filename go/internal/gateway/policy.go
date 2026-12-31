package gateway

import (
	"errors"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/approval"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
)

// ErrUnknown preserves the distinction between refusal and a possible effect.
// Sharing this marker does not require registering any tools in the Office.
var ErrUnknown = errors.New("unconfirmed gateway outcome. Check the signed log and reconcile before any retry")

func init() {
	approval.RegisterKind("gateway_grant",
		"One DECISION: authorize approves the named Manager and exact supplier scope until the stated expiry. The operating parameters must already include the matching route and Manager. Use expires_at in UTC with milliseconds or legacy expires_ms in Unix milliseconds. Access ends at that instant.",
		"Catalog reads can repeat. A draft requires the exact disclosed public body and a distinct operation_id. Neither route permits publication, spending or ordering.",
		"A signed intent consumes the operation before dispatch. Failure or a missing result gives no permission to repeat it. Reconcile with the supplier before considering another operation.",
		"A new grant leaves earlier grants in place. Use gateway_revoke with the earlier approval sequence or replace the operating parameters to invalidate earlier grants.")
	approval.RegisterKind("gateway_revoke",
		"DECISION: authorize withdraws the cited grant for future dispatches. Work already admitted may finish. Existing receipts and duties remain.")
}

// ActiveAt implements the public input format used by the Rust checker. Keep
// the signed representation intact, including when the legacy form is used.
func ActiveAt(proposal map[string]any, now time.Time) bool {
	at, hasAt := proposal["expires_at"]
	ms, hasMS := proposal["expires_ms"]
	if hasAt == hasMS {
		return false
	}
	if hasMS {
		end, ok := entry.Int(ms)
		return ok && now.UnixMilli() < int64(end)
	}
	const layout = "2006-01-02T15:04:05.000Z"
	text, ok := at.(string)
	if !ok || len(text) != len(layout) {
		return false
	}
	t, err := time.Parse(layout, text)
	return err == nil && t.Format(layout) == text && t.UnixMilli() >= 0 && now.Before(t)
}
