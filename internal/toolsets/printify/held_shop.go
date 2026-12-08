package printify

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"

	api "github.com/Coeternal-LLC/director-office/internal/printify"
	"github.com/Coeternal-LLC/director-office/internal/tools"
)

// HeldShop exposes one office confirmation tool. The sole vendor capability it holds
// is an order lookup for the configured shop. Raw recipient data never leaves the lookup.
type HeldShop struct{ *Confirmation }

func (*HeldShop) System() string { return "Printify held-order staging" }
func (*HeldShop) Host() string   { return "api.printify.com" }
func newHeldShop(env tools.Env) (*HeldShop, error) {
	shop := env("PRINTIFY_SHOP_ID")
	if !regexp.MustCompile(`^[0-9]+$`).MatchString(shop) || env("PRINTIFY_CONFIRM_CURRENCY") != "USD" {
		return nil, fmt.Errorf("held-order staging needs a numeric Printify shop ID and USD shop currency")
	}
	client, err := api.New(api.Base, env("PRINTIFY_API_TOKEN"), shop)
	if err != nil {
		return nil, err
	}
	client.HTTP.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	lookup := func(id string) (heldOrder, error) {
		raw, err := client.Order(id)
		if err != nil {
			var vendor *api.Error
			if errors.As(err, &vendor) {
				return heldOrder{}, fmt.Errorf("Printify order lookup returned HTTP %d", vendor.Status)
			}
			return heldOrder{}, fmt.Errorf("Printify order lookup failed")
		}
		return parseHeldOrder(raw, id)
	}
	return &HeldShop{&Confirmation{scope: api.Base + "/shops/" + shop, lookup: lookup}}, nil
}
