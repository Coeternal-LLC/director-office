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
)

// ShopLimit clamps the latest stored limit to the current Director ceiling.
// Removing the ceiling or the tool disables sales using this limit.
func ShopLimit(all []entry.Entry, name string) (cents int64, seq int, ok bool) {
	p, active, err := InForce(all)
	if err != nil || !active {
		return 0, 0, false
	}
	ceiling, err := Cents(p.Tools[ShopLimitTool], name)
	if err != nil {
		return 0, 0, false
	}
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
		return min(int64(n), ceiling), i, true
	}
	return 0, 0, false
}
