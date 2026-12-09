// Package printify gives the manager Printify (print-on-demand) up to, not including, payment:
// the catalog, the company's designs uploaded, products with their mockups, shipping costs, and
// orders that wait on hold. Printify charges an order when it is sent to production, and that
// step is not offered.
//
// Settings: PRINTIFY_API_TOKEN (required), PRINTIFY_SHOP_ID (optional when the token sees one
// shop), PRINTIFY_MANUAL_APPROVAL=on (required before orders can be made: a person confirms the
// shop is set to manual order approval, since new shops send orders to production, and charge
// for them, after 24 hours on their own), TEST_SHIP_TO (a JSON recipient: name, address1,
// address2, city, state_code, country_code, zip). Ship-to addresses never pass through the
// manager and are withheld from the log.
package printify

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/Coeternal-LLC/director-office/internal/designs"
	"github.com/Coeternal-LLC/director-office/internal/printify"
	"github.com/Coeternal-LLC/director-office/internal/tools"
)

func init() { tools.Register("printify", New) }

type Printify struct {
	walletSale   bool
	confirmation *Confirmation
	client       *printify.Client
	ship         *printify.Address
	manualOK     bool
	shopOnce     sync.Once
	shopErr      error
	mu           sync.Mutex
	uploaded     map[string]string // design -> Printify image id
	blueprints   []any
}

func New(env tools.Env) (tools.Toolset, string, error) {
	mode := env("PRINTIFY_CONFIRM_REHEARSAL")
	if mode == "on" || mode == "held-read-only" {
		if env("SHOP") != "testnet" || env("ANCHOR_CHAIN_ID") != "84532" {
			return nil, "", fmt.Errorf("Printify rehearsal requires Base Sepolia staging")
		}
		if mode == "held-read-only" {
			p, err := newHeldShop(env)
			if err != nil {
				return nil, "", err
			}
			return p, "", nil
		}
		c, err := newRehearsalConfirmation()
		return c, "", err
	}
	walletSale := mode == "wallet-sale"
	if walletSale && (env("SHOP") != "testnet" || env("ANCHOR_CHAIN_ID") != "84532" || env("PRINTIFY_SHOP_ID") != "30068673" || env("PRINTIFY_MANUAL_APPROVAL") != "on" || env("PRINTIFY_CONFIRM_CURRENCY") != "USD" || env("PRINTIFY_BASE_URL") != "") {
		return nil, "", fmt.Errorf("wallet sale requires the manually approved USD staging shop on Base Sepolia")
	}
	tok := env("PRINTIFY_API_TOKEN")
	if tok == "" {
		return nil, "PRINTIFY_API_TOKEN is not set", nil
	}
	base := env("PRINTIFY_BASE_URL")
	if base == "" {
		base = printify.Base
	}
	c, err := printify.New(base, tok, env("PRINTIFY_SHOP_ID"))
	if err != nil {
		return nil, "", err
	}
	p := &Printify{walletSale: walletSale, client: c, manualOK: env("PRINTIFY_MANUAL_APPROVAL") == "on", uploaded: map[string]string{}}
	if v := env("TEST_SHIP_TO"); v != "" {
		var r map[string]string
		if err := json.Unmarshal([]byte(v), &r); err != nil {
			return nil, "", fmt.Errorf("TEST_SHIP_TO: not a JSON recipient: %v", err)
		}
		if r["name"] == "" || r["address1"] == "" || r["city"] == "" || r["zip"] == "" || r["country_code"] == "" {
			return nil, "", fmt.Errorf("TEST_SHIP_TO needs name, address1, city, zip and country_code")
		}
		first, last, _ := strings.Cut(r["name"], " ")
		if last == "" {
			last = first
		}
		p.ship = &printify.Address{FirstName: first, LastName: last, Company: r["company"], Email: r["email"], Phone: r["phone"],
			Country: r["country_code"], Region: r["state_code"], Address1: r["address1"], Address2: r["address2"],
			City: r["city"], Zip: r["zip"]}
	}
	if p.manualOK && c.Shop != "" && env("PRINTIFY_CONFIRM_CURRENCY") == "USD" {
		p.confirmation = &Confirmation{scope: c.Base + "/shops/" + c.Shop, lookup: p.heldOrder}
	}
	return p, "", nil
}

func (p *Printify) Name() string   { return "printify" }
func (p *Printify) System() string { return "Printify" }
func (p *Printify) Host() string   { return p.client.Host() }

func (p *Printify) Notes() string {
	if p.walletSale {
		return "Prepare one-variant unpublished product drafts using these company designs: " + strings.Join(designs.Names(), ", ") + ". The office handles payment and held-order creation. Publish Director-authorized office listings with the storefront tool."
	}
	n := "Printify print-on-demand, short of payment. You can search the catalog (blueprints) and print providers, " +
		"upload the company's designs, make unpublished products (which come with mockup images), quote shipping, " +
		"and place orders that wait on hold. Sending an order to production, which is when Printify charges, is not " +
		"available to you. Print only the company's designs: " + strings.Join(designs.Names(), ", ") + "."
	if !p.manualOK {
		n += " Orders are off until a person confirms the shop uses manual order approval."
	}
	if p.ship == nil {
		n += " No test address is set, so shipping quotes and orders will refuse."
	}
	return n
}

func (p *Printify) Specs() []tools.Spec {
	id := func(d string) map[string]any { return tools.String(d) }
	ship := tools.String(`"test": the test address in the office's settings (the only choice for now)`)
	specs := []tools.Spec{
		{Name: "printify_search_catalog", Operation: "read", Description: "Search Printify's blueprints (product types) by words in the title, brand or model.",
			Params: map[string]any{"query": tools.String("e.g. unisex tee, bella canvas 3001, mug")}, Required: []string{"query"}},
		{Name: "printify_print_providers", Operation: "read", Description: "Print providers that make a blueprint.",
			Params: map[string]any{"blueprint_id": tools.Integer("blueprint id")}, Required: []string{"blueprint_id"}},
		{Name: "printify_variants", Operation: "read", Description: "A provider's variants (sizes and colors) of a blueprint, with their placeholders (print positions).",
			Params:   map[string]any{"blueprint_id": tools.Integer("blueprint id"), "print_provider_id": tools.Integer("print provider id")},
			Required: []string{"blueprint_id", "print_provider_id"}},
		{Name: "printify_create_product", Operation: "create",
			Description: "Make an unpublished product from a company design, with mockup images. Free; nothing is printed or charged.",
			Params: map[string]any{"title": tools.String("product title"), "description": tools.String("product description"),
				"blueprint_id": tools.Integer("blueprint id"), "print_provider_id": tools.Integer("print provider id"),
				"variant_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "variant ids to offer"},
				"price_cents": tools.Integer("retail price in cents"), "design": tools.String("one of: " + strings.Join(designs.Names(), ", ")),
				"position": tools.String("print position, e.g. front")},
			Required: []string{"title", "blueprint_id", "print_provider_id", "variant_ids", "price_cents", "design", "position"}},
		{Name: "printify_get_product", Operation: "read", Description: "One product, with its mockup images.",
			Params: map[string]any{"product_id": id("product id")}, Required: []string{"product_id"}},
		{Name: "printify_delete_product", Operation: "delete", Description: "Delete a product.",
			Params: map[string]any{"product_id": id("product id")}, Required: []string{"product_id"}},
		{Name: "printify_shipping_cost", Operation: "read", Description: "Shipping options and prices (cents) for one item to the test address.",
			Params:   map[string]any{"product_id": id("product id"), "variant_id": tools.Integer("variant id"), "ship_to": ship},
			Required: []string{"product_id", "variant_id", "ship_to"}},
		{Name: "printify_create_order", Operation: "create",
			Description: "Place an order for one item to the test address. It waits on hold, uncharged; it cannot be sent to production from here.",
			Params: map[string]any{"product_id": id("product id"), "variant_id": tools.Integer("variant id"),
				"quantity": tools.Integer("1 to 5, default 1"), "ship_to": ship},
			Required: []string{"product_id", "variant_id", "ship_to"}},
		{Name: "printify_get_order", Operation: "read", Description: "One order: status, line items, costs.",
			Params: map[string]any{"order_id": id("order id")}, Required: []string{"order_id"}},
		{Name: "printify_cancel_order", Operation: "cancel", Description: "Cancel an order that has not been paid for.",
			Params: map[string]any{"order_id": id("order id")}, Required: []string{"order_id"}},
	}
	if p.walletSale {
		filtered := specs[:0]
		for _, spec := range specs {
			if walletTool(spec.Name) {
				filtered = append(filtered, spec)
			}
		}
		specs = filtered
	}
	if p.confirmation != nil {
		specs = append(specs, p.confirmation.Specs()...)
	}
	return specs
}

func (p *Printify) shop() error {
	if p.client.Shop != "" {
		return nil
	}
	p.shopOnce.Do(func() {
		s, err := p.client.Shops()
		if err != nil {
			p.shopErr = fmt.Errorf("finding the shop: %w", err)
			return
		}
		if len(s) != 1 {
			p.shopErr = fmt.Errorf("the token sees %d shops; set PRINTIFY_SHOP_ID", len(s))
			return
		}
		m, _ := s[0].(map[string]any)
		if f, ok := m["id"].(float64); ok {
			p.client.Shop = fmt.Sprintf("%d", int64(f))
		} else {
			p.client.Shop = fmt.Sprint(m["id"])
		}
	})
	return p.shopErr
}

// upload puts a design in Printify's media library once per run of the office.
func (p *Printify) upload(name string) (string, string, error) {
	b, err := designs.PNG(name)
	if err != nil {
		return "", "", err
	}
	sum, _ := designs.SHA256(name)
	p.mu.Lock()
	defer p.mu.Unlock()
	if id, ok := p.uploaded[name]; ok {
		return id, sum, nil
	}
	res, err := p.client.UploadImage(name+"-"+sum[:12]+".png", base64.StdEncoding.EncodeToString(b))
	if err != nil {
		return "", "", err
	}
	id := fmt.Sprint(res["id"])
	if id == "" || id == "<nil>" {
		return "", "", fmt.Errorf("upload returned no image id")
	}
	p.uploaded[name] = id
	return id, sum, nil
}

func (p *Printify) address(a map[string]any) (printify.Address, error) {
	if tools.Str(a, "ship_to") != "test" {
		return printify.Address{}, fmt.Errorf(`ship_to must be "test": real customer orders are not wired up yet`)
	}
	if p.ship == nil {
		return printify.Address{}, fmt.Errorf("no test address is set (TEST_SHIP_TO)")
	}
	return *p.ship, nil
}

func (p *Printify) redact(err error) error {
	if err == nil || p.ship == nil {
		return err
	}
	s := err.Error()
	for _, v := range []string{p.ship.FirstName + " " + p.ship.LastName, p.ship.Company, p.ship.Address1,
		p.ship.Address2, p.ship.City, p.ship.Zip, p.ship.Phone, p.ship.Email} {
		if len(v) >= 3 {
			s = strings.ReplaceAll(s, v, "[withheld]")
		}
	}
	return fmt.Errorf("%s", s)
}

func withhold(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, val := range x {
			if k == "address_to" || k == "address" || k == "recipient" {
				out[k] = tools.Private{Value: val}
			} else {
				out[k] = withhold(val)
			}
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = withhold(val)
		}
		return out
	}
	return v
}

func (p *Printify) searchBlueprints(q string) ([]any, error) {
	p.mu.Lock()
	bps := p.blueprints
	p.mu.Unlock()
	if bps == nil {
		var err error
		if bps, err = p.client.Blueprints(); err != nil {
			return nil, err
		}
		p.mu.Lock()
		p.blueprints = bps
		p.mu.Unlock()
	}
	words := strings.Fields(strings.ToLower(q))
	type hit struct {
		score int
		v     map[string]any
	}
	var hits []hit
	for _, b := range bps {
		m, _ := b.(map[string]any)
		text := strings.ToLower(fmt.Sprint(m["title"], " ", m["brand"], " ", m["model"]))
		n := 0
		for _, w := range words {
			if strings.Contains(text, w) {
				n++
			}
		}
		if n > 0 {
			hits = append(hits, hit{n, map[string]any{"id": m["id"], "title": m["title"], "brand": m["brand"], "model": m["model"]}})
		}
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].score > hits[j].score })
	out := []any{}
	for i, h := range hits {
		if i == 25 {
			break
		}
		out = append(out, h.v)
	}
	return out, nil
}

func walletTool(name string) bool {
	switch name {
	case "printify_search_catalog", "printify_print_providers", "printify_variants", "printify_create_product", "printify_get_product", Confirm:
		return true
	}
	return false
}

func (p *Printify) Run(c tools.Call) (tools.Result, error) {
	if p.walletSale && !walletTool(c.Name) {
		return tools.Result{}, fmt.Errorf("tool unavailable during wallet rehearsal")
	}
	if c.Name == Confirm && p.confirmation != nil {
		return p.confirmation.Run(c)
	}
	a := c.Args
	var out any
	var err error
	switch c.Name {
	case "printify_search_catalog":
		out, err = p.searchBlueprints(tools.Str(a, "query"))
		return tools.Result{Output: out}, err
	case "printify_print_providers":
		bp, _ := tools.Int(a, "blueprint_id")
		out, err = p.client.PrintProviders(bp)
		return tools.Result{Output: out}, err
	case "printify_variants":
		bp, _ := tools.Int(a, "blueprint_id")
		pp, _ := tools.Int(a, "print_provider_id")
		out, err = p.client.Variants(bp, pp)
		return tools.Result{Output: out}, err
	}
	if err := p.shop(); err != nil {
		return tools.Result{}, err
	}
	switch c.Name {
	case "printify_create_product":
		name := tools.Str(a, "design")
		img, sum, uerr := p.upload(name)
		if uerr != nil {
			return tools.Result{}, uerr
		}
		var vids []int64
		if raw, ok := a["variant_ids"].([]any); ok {
			for _, v := range raw {
				if f, ok := v.(float64); ok && f > 0 {
					vids = append(vids, int64(f))
				}
			}
		}
		if len(vids) == 0 || len(vids) > 100 {
			return tools.Result{}, fmt.Errorf("variant_ids must list 1 to 100 variant ids")
		}
		bp, _ := tools.Int(a, "blueprint_id")
		pp, _ := tools.Int(a, "print_provider_id")
		price, _ := tools.Int(a, "price_cents")
		if price <= 0 {
			return tools.Result{}, fmt.Errorf("price_cents must be positive")
		}
		pos := tools.Str(a, "position")
		if pos == "" {
			pos = "front"
		}
		var prod map[string]any
		prod, err = p.client.CreateProduct(printify.ProductRequest{Title: tools.Str(a, "title"),
			Description: tools.Str(a, "description"), Blueprint: bp, Provider: pp, VariantIDs: vids,
			PriceCents: price, Position: pos, ImageID: img})
		if err == nil {
			out = map[string]any{"product": trimProduct(prod), "design": map[string]any{"design": name, "design_sha256": sum, "image_id": img}}
		}
	case "printify_get_product":
		var prod map[string]any
		prod, err = p.client.Product(tools.Str(a, "product_id"))
		out = trimProduct(prod)
	case "printify_delete_product":
		id := tools.Str(a, "product_id")
		err = p.client.DeleteProduct(id)
		out = map[string]any{"deleted": id}
	case "printify_shipping_cost", "printify_create_order":
		addr, aerr := p.address(a)
		if aerr != nil {
			return tools.Result{}, aerr
		}
		v, _ := tools.Int(a, "variant_id")
		q, _ := tools.Int(a, "quantity")
		if q == 0 {
			q = 1
		}
		if q < 1 || q > 5 {
			return tools.Result{}, fmt.Errorf("quantity must be 1 to 5")
		}
		line := []printify.LineItem{{ProductID: tools.Str(a, "product_id"), VariantID: v, Quantity: int(q)}}
		if c.Name == "printify_shipping_cost" {
			out, err = p.client.ShippingCost(addr, line)
		} else {
			if !p.manualOK {
				return tools.Result{}, fmt.Errorf("orders are off: a person must confirm the shop uses manual order approval (PRINTIFY_MANUAL_APPROVAL=on)")
			}
			ext := "coeternal-" + c.IdempotencyKey
			if len(ext) > 32 {
				ext = ext[:32] // the intent hash's prefix still names the call, so a retry is recognized
			}
			out, err = p.client.CreateOrder(ext, "coeternal test order", addr, line)
		}
		err = p.redact(err)
	case "printify_get_order":
		out, err = p.client.Order(tools.Str(a, "order_id"))
	case "printify_cancel_order":
		out, err = p.client.CancelOrder(tools.Str(a, "order_id"))
	default:
		return tools.Result{}, fmt.Errorf("no such tool %q", c.Name)
	}
	if err != nil {
		return tools.Result{}, err
	}
	return tools.Result{Output: withhold(out)}, nil
}

// trimProduct keeps what the manager needs from a product: identity, variants offered, mockups.
func trimProduct(prod map[string]any) map[string]any {
	if prod == nil {
		return nil
	}
	out := map[string]any{}
	for _, k := range []string{"id", "title", "blueprint_id", "print_provider_id", "visible", "created_at"} {
		if v, ok := prod[k]; ok {
			out[k] = v
		}
	}
	var vars []any
	if vs, ok := prod["variants"].([]any); ok {
		for _, v := range vs {
			m, _ := v.(map[string]any)
			if m["is_enabled"] == true {
				vars = append(vars, map[string]any{"id": m["id"], "title": m["title"], "price": m["price"], "cost": m["cost"]})
			}
		}
	}
	out["variants"] = vars
	var imgs []any
	if is, ok := prod["images"].([]any); ok {
		for i, im := range is {
			if i == 12 {
				break
			}
			m, _ := im.(map[string]any)
			imgs = append(imgs, map[string]any{"src": m["src"], "position": m["position"], "is_default": m["is_default"]})
		}
	}
	out["mockups"] = imgs
	return out
}

func (p *Printify) UseLog(l tools.LogReader) {
	if p.confirmation != nil {
		p.confirmation.UseLog(l)
	}
}
func (p *Printify) Proposal(id string, cap int) (map[string]any, error) {
	if p.confirmation == nil {
		return nil, fmt.Errorf("held-order confirmations are disabled")
	}
	return p.confirmation.Proposal(id, cap)
}

func (p *Printify) heldOrder(id string) (heldOrder, error) {
	raw, err := p.client.Order(id)
	if err != nil {
		return heldOrder{}, p.redact(err)
	}
	return parseHeldOrder(raw, id)
}
