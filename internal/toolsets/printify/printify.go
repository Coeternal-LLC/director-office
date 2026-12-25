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
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/Coeternal-LLC/director-office/internal/approval"
	"github.com/Coeternal-LLC/director-office/internal/designs"
	"github.com/Coeternal-LLC/director-office/internal/printify"
	"github.com/Coeternal-LLC/director-office/internal/tools"
)

func init() {
	tools.Register("printify", New)
	approval.RegisterKind(ProposalKind,
		`Approves exactly one product, and only when the Director's DECISION line is exactly "authorize"; any other answer approves nothing.`,
		"printify_create_product must repeat every term of the proposal exactly (title, description, blueprint_id, print_provider_id, variant_ids in any order, price_cents, design, position); any difference is refused before Printify is called.",
		"An approval is used up by the first call that cites it and does not fail, or that has no result; a second product needs a new approval.",
		"The design must be one of the company's own designs; the price must be within the operating parameters' max_price_cents for printify_create_product.",
		"The product is made unpublished. Creating it prints and charges nothing; orders stay on hold and are never sent to production by the office.")
}

type Printify struct {
	client     *printify.Client
	ship       *printify.Address
	manualOK   bool
	shopOnce   sync.Once
	shopErr    error
	mu         sync.Mutex
	uploaded   map[string]string // design -> Printify image id
	blueprints []any
	log        tools.LogReader
	createMu   sync.Mutex // one product creation at a time, so an approval is checked and used once
}

// ProposalKind is the kind of Director proposal that approves one product.
const ProposalKind = "printify_product"

// proposalKeys are the terms a product call must repeat exactly from its approval.
var proposalKeys = []string{"title", "description", "blueprint_id", "print_provider_id", "variant_ids",
	"price_cents", "design", "position"}

// PriceLimit is the key in printify_create_product's operating parameters that caps
// a product's retail price, in cents. The Director sets it; the tool refuses without one.
const PriceLimit = "max_price_cents"

func (p *Printify) UseLog(l tools.LogReader) { p.log = l }

func New(env tools.Env) (tools.Toolset, string, error) {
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
	p := &Printify{client: c, manualOK: env("PRINTIFY_MANUAL_APPROVAL") == "on", uploaded: map[string]string{}}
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
		p.ship = &printify.Address{FirstName: first, LastName: last, Company: r["company"], Phone: r["phone"],
			Country: r["country_code"], Region: r["state_code"], Address1: r["address1"], Address2: r["address2"],
			City: r["city"], Zip: r["zip"]}
	}
	return p, "", nil
}

func (p *Printify) Name() string   { return "printify" }
func (p *Printify) System() string { return "Printify" }
func (p *Printify) Host() string   { return p.client.Host() }

func (p *Printify) Notes() string {
	n := "Printify print-on-demand, short of payment. You can search the catalog (blueprints) and print providers, " +
		"upload the company's designs, make unpublished products (which come with mockup images), quote shipping, " +
		"and place orders that wait on hold. Sending an order to production, which is when Printify charges, is not " +
		"available to you. Print only the company's designs: " + strings.Join(designs.Names(), ", ") + ". " +
		"Each product needs its own Director approval: a decision of exactly \"authorize\" on a request whose " +
		"context." + approval.ProposalKey + " is a " + ProposalKind + " proposal listing title, description, blueprint_id, " +
		"print_provider_id, variant_ids, price_cents, design and position. Read it with printify_read_authorization, " +
		"then call printify_create_product with its log seq as authorization_seq and the same terms. One approval " +
		"makes one product, and its price must be within the operating parameters' max_price_cents. If you have no " +
		"approval, say what you would propose and stop."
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
	return []tools.Spec{
		{Name: "printify_search_catalog", Operation: "read", Description: "Search Printify's blueprints (product types) by words in the title, brand or model.",
			Params: map[string]any{"query": tools.String("e.g. unisex tee, bella canvas 3001, mug")}, Required: []string{"query"}},
		{Name: "printify_print_providers", Operation: "read", Description: "Print providers that make a blueprint.",
			Params: map[string]any{"blueprint_id": tools.Integer("blueprint id")}, Required: []string{"blueprint_id"}},
		{Name: "printify_variants", Operation: "read", Description: "A provider's variants (sizes and colors) of a blueprint, with their placeholders (print positions).",
			Params:   map[string]any{"blueprint_id": tools.Integer("blueprint id"), "print_provider_id": tools.Integer("print provider id")},
			Required: []string{"blueprint_id", "print_provider_id"}},
		{Name: "printify_read_authorization", Operation: "read",
			Description: "Read a Director decision that approves one product: its proposal, and whether it can still be used.",
			Params:      map[string]any{"authorization_seq": tools.Integer("log seq of the Director's decision")},
			Required:    []string{"authorization_seq"}},
		{Name: "printify_create_product", Operation: "create",
			Description: "Make an unpublished product from a company design, with mockup images, as a Director decision approved it. Free; nothing is printed or charged.",
			Limits:      map[string]string{PriceLimit: "the most a product's retail price may be, in whole cents. The tool refuses a product priced above it, and refuses every call while it is missing."},
			Params: map[string]any{"authorization_seq": tools.Integer("log seq of the Director's decision approving this product"),
				"title": tools.String("product title"), "description": tools.String("product description"),
				"blueprint_id": tools.Integer("blueprint id"), "print_provider_id": tools.Integer("print provider id"),
				"variant_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "variant ids to offer"},
				"price_cents": tools.Integer("retail price in cents"), "design": tools.String("one of: " + strings.Join(designs.Names(), ", ")),
				"position": tools.String("print position, e.g. front")},
			Required: []string{"authorization_seq", "title", "blueprint_id", "print_provider_id", "variant_ids", "price_cents", "design", "position"}},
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

// Facts is what the office can vouch for about a printify_create_product call (tools.KnowsFacts): whether the
// decision it cites approves a product, whether that approval is spent, whether the call keeps to it, and the
// price against the Director's limit. About its other tools it knows nothing.
func (p *Printify) Facts(c tools.Call) tools.Known {
	k := tools.Known{Facts: map[string]bool{}, Amounts: map[string]int64{}}
	if c.Name != "printify_create_product" || p.log == nil {
		return k
	}
	if n, ok := tools.Int(c.Args, "price_cents"); ok && n >= 0 {
		k.Amounts["price"] = n
	}
	if n, err := approval.Cents(c.Limits, PriceLimit); err == nil {
		k.Amounts["max_price"] = n
	}
	g, err := p.grant(c.Args)
	k.Facts["approved"] = err == nil
	if err == nil { // with no approval there is nothing to be spent or kept to
		k.Facts["approval_used"] = approval.Used(p.log.All(), g.Seq, c.Name, c.IdempotencyKey) != nil
		k.Facts["terms_match"] = len(approval.Match(g.Proposal, c.Args, proposalKeys, "variant_ids")) == 0
	}
	return k
}

func (p *Printify) Run(c tools.Call) (tools.Result, error) {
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
	case "printify_read_authorization":
		g, err := p.grant(a)
		if err != nil {
			return tools.Result{}, err
		}
		use := "unused: it can make one product"
		if uerr := approval.Used(p.log.All(), g.Seq, "printify_create_product", ""); uerr != nil {
			use = uerr.Error()
		}
		return tools.Result{Output: map[string]any{"authorization_seq": g.Seq, "request_seq": g.RequestSeq,
			"proposal": g.Proposal, "problems": checkProposal(g.Proposal, -1), "use": use,
			"note": "the price is also checked against the operating parameters when the product is made"}}, nil
	}
	if err := p.shop(); err != nil {
		return tools.Result{}, err
	}
	switch c.Name {
	case "printify_create_product":
		p.createMu.Lock()
		defer p.createMu.Unlock()
		g, gerr := p.grant(a)
		if gerr != nil {
			return tools.Result{}, gerr
		}
		maxPrice, lerr := approval.Cents(c.Limits, PriceLimit)
		if lerr != nil {
			return tools.Result{}, lerr
		}
		if probs := checkProposal(g.Proposal, maxPrice); len(probs) > 0 {
			return tools.Result{}, fmt.Errorf("the approved proposal cannot be made: %s", strings.Join(probs, "; "))
		}
		if d := approval.Match(g.Proposal, a, proposalKeys, "variant_ids"); len(d) > 0 {
			return tools.Result{}, fmt.Errorf("the call does not match the approval at seq %d: %s", g.Seq, strings.Join(d, "; "))
		}
		if uerr := approval.Used(p.log.All(), g.Seq, c.Name, c.IdempotencyKey); uerr != nil {
			return tools.Result{}, uerr
		}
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
			out = map[string]any{"product": trimProduct(prod), "design": map[string]any{"design": name, "design_sha256": sum, "image_id": img},
				"authorization_seq": g.Seq}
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

// grant reads the approval named by the call's authorization_seq.
func (p *Printify) grant(a map[string]any) (approval.Grant, error) {
	if p.log == nil {
		return approval.Grant{}, fmt.Errorf("the company log is not available, so no approval can be checked")
	}
	seq, ok := tools.Int(a, approval.SeqArg)
	if !ok {
		return approval.Grant{}, fmt.Errorf("authorization_seq must be a whole number")
	}
	return approval.Find(p.log.All(), int(seq), ProposalKind)
}

// checkProposal lists what keeps an approved proposal from being made; nil means none. maxPrice
// is the operating parameters' price limit in cents, or -1 to leave the price unchecked.
func checkProposal(prop map[string]any, maxPrice int64) []string {
	var probs []string
	if t := strings.TrimSpace(fmt.Sprint(prop["title"])); prop["title"] == nil || t == "" || len([]rune(t)) > 100 {
		probs = append(probs, "title must be 1 to 100 characters")
	}
	for _, k := range []string{"blueprint_id", "print_provider_id"} {
		if n, ok := prop[k].(float64); !ok || n <= 0 || n != float64(int64(n)) {
			probs = append(probs, k+" must be a positive whole number")
		}
	}
	if v, ok := prop["variant_ids"].([]any); !ok || len(v) == 0 || len(v) > 100 {
		probs = append(probs, "variant_ids must list 1 to 100 variant ids")
	}
	if n, ok := prop["price_cents"].(float64); !ok || n < 1 || n != float64(int64(n)) {
		probs = append(probs, "price_cents must be a positive whole number")
	} else if maxPrice >= 0 && int64(n) > maxPrice {
		probs = append(probs, fmt.Sprintf("price_cents %d is above the operating parameters' limit of %d", int64(n), maxPrice))
	}
	if d, _ := prop["design"].(string); !slices.Contains(designs.Names(), d) {
		probs = append(probs, "design must be one of: "+strings.Join(designs.Names(), ", "))
	}
	if pos, _ := prop["position"].(string); strings.TrimSpace(pos) == "" {
		probs = append(probs, "position must be given, e.g. front")
	}
	return probs
}
