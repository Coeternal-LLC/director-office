package approval

import (
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
)

// Shop limits are figures the manager sets for the company's shops, such as the most a card
// checkout may charge for one item. The manager sets one with the set_shop_limit tool
// (go/internal/toolsets/limits), within the ceiling the Director's operating parameters give that
// tool for the limit's name; the shops read the latest value from the log. A shop with no value
// set for a limit it needs refuses to sell rather than fall back to a number in code.

// ShopLimitTool is the manager tool that sets a shop limit.
const ShopLimitTool = "set_shop_limit"

// Shop limit names the office's shops read.
const (
	CardMaxPrice        = "card_max_price_cents"
	CertificateMaxPrice = "certificate_max_price_cents"
	WalletMaxCost       = "wallet_max_cost_cents"
)

// ShopLimitNames are all of them, in name order.
var ShopLimitNames = []string{CardMaxPrice, CertificateMaxPrice, WalletMaxCost}

// ShopLimit returns the latest value the manager set for a shop limit, in cents, and the seq of
// the tool result that set it.
func ShopLimit(all []entry.Entry, name string) (cents int64, seq int, ok bool) {
	for i := len(all) - 1; i >= 0; i-- {
		e := all[i]
		if e["kind"] != "result" || e["action"] != toolPrefix+ShopLimitTool || e["outcome"] != "success" {
			continue
		}
		out, _ := e["output"].(map[string]any)
		res, _ := out["result"].(map[string]any)
		if res["name"] != name {
			continue
		}
		n, isNum := res["cents"].(float64)
		if !isNum {
			if v, isInt := res["cents"].(int64); isInt {
				n, isNum = float64(v), true
			}
		}
		if !isNum || n < 0 || n != float64(int64(n)) {
			continue
		}
		return int64(n), i, true
	}
	return 0, 0, false
}
