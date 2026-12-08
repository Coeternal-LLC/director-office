// Package printful gives the manager Printful (print-on-demand) in drafts: the catalog, mockups,
// shipping rates and cost estimates, and draft orders, which Printful neither charges nor
// produces. Confirming an order, which charges the account and starts production, is not offered.
//
// Settings: PRINTFUL_API_KEY (required), PRINTFUL_STORE_ID (optional; found from the token when
// it can see exactly one store), PRINTFUL_DESIGN_BASE_URL (where Printful fetches the company's
// designs: the office's own /designs route), TEST_SHIP_TO (a JSON recipient in Printful's fields,
// for test orders and quotes). Ship-to addresses never pass through the manager, and are
// withheld from the log.
package printful

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Coeternal-LLC/director-office/internal/entry"
	"strconv"
	"strings"
	"sync"

	"github.com/Coeternal-LLC/director-office/internal/designs"
	"github.com/Coeternal-LLC/director-office/internal/printful"
	"github.com/Coeternal-LLC/director-office/internal/tools"
)

func init() { tools.Register("printful", New) }

type Printful struct {
	client     *printful.Client
	designBase string
	ship       *printful.Recipient
	mu         sync.Mutex
	log        tools.LogReader
	pinned     string
}

func New(env tools.Env) (tools.Toolset, string, error) {
	key := env("PRINTFUL_API_KEY")
	if key == "" {
		return nil, "PRINTFUL_API_KEY is not set", nil
	}
	base := env("PRINTFUL_BASE_URL")
	if base == "" {
		base = printful.Base
	}
	c, err := printful.New(base, key, env("PRINTFUL_STORE_ID"))
	if err != nil {
		return nil, "", err
	}
	p := &Printful{client: c, pinned: c.StoreID, designBase: strings.TrimRight(env("PRINTFUL_DESIGN_BASE_URL"), "/")}
	if v := env("TEST_SHIP_TO"); v != "" {
		var r printful.Recipient
		if err := json.Unmarshal([]byte(v), &r); err != nil {
			return nil, "", fmt.Errorf("TEST_SHIP_TO: not a JSON recipient: %v", err)
		}
		if r.Name == "" || r.Address1 == "" || r.City == "" || r.Zip == "" || r.CountryCode == "" {
			return nil, "", fmt.Errorf("TEST_SHIP_TO needs name, address1, city, zip and country_code")
		}
		p.ship = &r
	}
	return p, "", nil
}

func (p *Printful) Name() string   { return "printful" }
func (p *Printful) System() string { return "Printful" }
func (p *Printful) Host() string   { return p.client.Host() }

func (p *Printful) Notes() string {
	n := "Printful print-on-demand, in drafts only. You can browse the catalog, render mockups, quote shipping " +
		"and costs, and make draft orders, which Printful neither charges nor produces. Confirming an order is not " +
		"available to you. Print only the company's designs: " + strings.Join(designs.Names(), ", ") + ". " +
		"Find a product's variant ids (size and color) with printful_product before using them."
	if p.ship == nil {
		n += " No test address is set, so quotes and draft orders will refuse."
	}
	if p.designBase == "" {
		n += " No design address is set, so mockups, quotes and draft orders will refuse."
	}
	return n + " Use printful_stores to inspect available stores and printful_select_store to set the active store for subsequent tools."
}

var (
	pDesign    = tools.String("one of the company's designs: " + strings.Join(designs.Names(), ", "))
	pVariant   = tools.Integer("catalog variant id (a size and color of a product), from printful_product")
	pPlacement = tools.String("placement, e.g. front or back")
	pTechnique = tools.String("print technique for that placement, e.g. dtg")
)

func (p *Printful) Specs() []tools.Spec {
	item := map[string]any{"variant_id": pVariant, "design": pDesign, "placement": pPlacement,
		"technique": pTechnique, "quantity": tools.Integer("1 to 5, default 1")}
	need := []string{"variant_id", "design", "placement", "technique"}
	withShip := map[string]any{"ship_to": tools.String(`"test": the test address in the office's settings (the only choice for now)`)}
	for k, v := range item {
		withShip[k] = v
	}
	return []tools.Spec{
		{Name: "printful_stores", Operation: "read", Description: "List available Printful store IDs and names, and the selected store."},
		{Name: "printful_select_store", Operation: "configure", Description: "Select an available Printful store for subsequent operations.", Params: map[string]any{"store_id": tools.Integer("Printful store ID")}, Required: []string{"store_id"}},
		{Name: "printful_catalog", Operation: "read", Description: "Browse Printful's catalog of products.",
			Params: map[string]any{"limit": tools.Integer("1 to 100, default 20"), "offset": tools.Integer("from 0"),
				"category_ids": tools.String("optional comma-separated category ids")}},
		{Name: "printful_product", Operation: "read", Description: "One catalog product with its variants (sizes and colors), placements and techniques.",
			Params: map[string]any{"product_id": tools.Integer("catalog product id")}, Required: []string{"product_id"}},
		{Name: "printful_mockup", Operation: "read", Description: "Render preview images of a company design on a product.",
			Params: map[string]any{"product_id": tools.Integer("catalog product id"), "variant_id": pVariant,
				"design": pDesign, "placement": pPlacement, "technique": pTechnique},
			Required: []string{"product_id", "variant_id", "design", "placement", "technique"}},
		{Name: "printful_shipping_rates", Operation: "read", Description: "Shipping options and prices for one item to the test address.",
			Params: withShip, Required: append(need, "ship_to")},
		{Name: "printful_estimate", Operation: "read", Description: "What one item would cost in all (production, shipping, tax) to the test address.",
			Params: withShip, Required: append(need, "ship_to")},
		{Name: "printful_create_draft_order", Operation: "create",
			Description: "Make a draft order for one item to the test address. Drafts are not charged and not produced.",
			Params:      withShip, Required: append(need, "ship_to")},
		{Name: "printful_get_order", Operation: "read", Description: "One order: status, items, costs.",
			Params: map[string]any{"order_id": tools.String("order id")}, Required: []string{"order_id"}},
		{Name: "printful_delete_draft_order", Operation: "delete", Description: "Delete an order that is still a draft.",
			Params: map[string]any{"order_id": tools.String("order id")}, Required: []string{"order_id"}},
	}
}

func (p *Printful) UseLog(log tools.LogReader) { p.log = log }

func (p *Printful) selected() string {
	if p.pinned != "" {
		return p.pinned
	}
	if p.log != nil {
		all := p.log.All()
		for i := len(all) - 1; i >= 0; i-- {
			e := all[i]
			if e["action"] == "manager tool: printful_select_store" && e["kind"] == "result" && e["role"] == "manager" && e["outcome"] == "success" {
				out, _ := e["output"].(map[string]any)
				r, _ := out["result"].(map[string]any)
				if id := entry.Str(r["store_id"]); id != "" {
					return id
				}
			}
		}
	}
	return ""
}

func (p *Printful) stores() ([]map[string]string, error) {
	c := *p.client
	c.StoreID = ""
	reply, err := c.Stores()
	if err != nil {
		return nil, err
	}
	data, _ := reply["data"].([]any)
	list := []map[string]string{}
	for _, v := range data {
		row, _ := v.(map[string]any)
		id, ok := entry.Int(row["id"])
		if !ok || id <= 0 {
			return nil, fmt.Errorf("invalid Printful store ID")
		}
		sid := strconv.Itoa(id)
		if p.pinned != "" && p.pinned != sid {
			continue
		}
		list = append(list, map[string]string{"id": sid, "name": entry.Str(row["name"])})
	}
	return list, nil
}

func (p *Printful) item(a map[string]any, ext string) (printful.Item, string, error) {
	if p.designBase == "" {
		return printful.Item{}, "", fmt.Errorf("no design address is set (PRINTFUL_DESIGN_BASE_URL)")
	}
	name := tools.Str(a, "design")
	sum, err := designs.SHA256(name)
	if err != nil {
		return printful.Item{}, "", err
	}
	v, ok := tools.Int(a, "variant_id")
	if !ok || v <= 0 {
		return printful.Item{}, "", fmt.Errorf("variant_id must be a catalog variant id")
	}
	q, _ := tools.Int(a, "quantity")
	if q == 0 {
		q = 1
	}
	if q < 1 || q > 5 {
		return printful.Item{}, "", fmt.Errorf("quantity must be 1 to 5")
	}
	pl, tq := tools.Str(a, "placement"), tools.Str(a, "technique")
	if pl == "" || tq == "" {
		return printful.Item{}, "", fmt.Errorf("placement and technique are required")
	}
	return printful.Item{CatalogVariantID: v, Quantity: int(q), Placement: pl, Technique: tq,
		FileURL: p.designBase + "/" + name + ".png", ExternalID: ext}, sum, nil
}

func (p *Printful) recipient(a map[string]any) (printful.Recipient, error) {
	if tools.Str(a, "ship_to") != "test" {
		return printful.Recipient{}, fmt.Errorf(`ship_to must be "test": real customer orders are not wired up yet`)
	}
	if p.ship == nil {
		return printful.Recipient{}, fmt.Errorf("no test address is set (TEST_SHIP_TO)")
	}
	return *p.ship, nil
}

// redact removes the test address's own words from an error, which Printful may quote back.
func (p *Printful) redact(err error) error {
	if err == nil || p.ship == nil {
		return err
	}
	s := err.Error()
	r := p.ship
	for _, v := range []string{r.Name, r.Company, r.Address1, r.Address2, r.City, r.Zip, r.Phone, r.Email} {
		if len(v) >= 3 {
			s = strings.ReplaceAll(s, v, "[withheld]")
		}
	}
	var pe *printful.Error
	if errors.As(err, &pe) {
		return fmt.Errorf("%s", s)
	}
	return errors.New(s)
}

// withhold marks addresses in Printful's answers private.
func withhold(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, val := range x {
			switch k {
			case "recipient", "address", "shipping_address", "address_to":
				out[k] = tools.Private{Value: val}
			default:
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

func (p *Printful) Run(c tools.Call) (tools.Result, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	selected := p.selected()
	if c.Name == "printful_stores" || c.Name == "printful_select_store" {
		list, err := p.stores()
		if err != nil {
			return tools.Result{}, err
		}
		if c.Name == "printful_stores" {
			return tools.Result{Output: map[string]any{"stores": list, "selected": selected}}, nil
		}
		id, ok := tools.Int(c.Args, "store_id")
		if ok && p.log != nil {
			for _, s := range list {
				if s["id"] == strconv.FormatInt(int64(id), 10) {
					return tools.Result{Output: map[string]any{"store_id": s["id"]}}, nil
				}
			}
		}
		return tools.Result{}, fmt.Errorf("choose an available store with the office log enabled")
	}
	if selected != "" {
		p.client.StoreID = selected
	} else if p.client.StoreID == "" {
		list, err := p.stores()
		if err != nil {
			return tools.Result{}, err
		}
		if len(list) != 1 {
			return tools.Result{}, fmt.Errorf("use printful_select_store to choose one of %d available stores", len(list))
		}
		p.client.StoreID = list[0]["id"]
	}
	a := c.Args
	var out any
	var err error
	design := map[string]any{}
	switch c.Name {
	case "printful_catalog":
		l, _ := tools.Int(a, "limit")
		o, _ := tools.Int(a, "offset")
		out, err = p.client.CatalogProducts(int(l), int(o), tools.Str(a, "category_ids"))
	case "printful_product":
		id, ok := tools.Int(a, "product_id")
		if !ok {
			return tools.Result{}, fmt.Errorf("product_id is required")
		}
		prod, err1 := p.client.CatalogProduct(id)
		if err1 != nil {
			return tools.Result{}, err1
		}
		vars, err2 := p.client.CatalogVariants(id)
		out, err = map[string]any{"product": prod, "variants": vars}, err2
	case "printful_mockup":
		it, sum, ierr := p.item(a, "")
		if ierr != nil {
			return tools.Result{}, ierr
		}
		pid, _ := tools.Int(a, "product_id")
		design = map[string]any{"design": tools.Str(a, "design"), "design_sha256": sum, "file_url": it.FileURL}
		out, err = p.client.Mockups(pid, []int64{it.CatalogVariantID}, it.Placement, it.Technique, it.FileURL)
	case "printful_shipping_rates", "printful_estimate", "printful_create_draft_order":
		r, rerr := p.recipient(a)
		if rerr != nil {
			return tools.Result{}, rerr
		}
		ext := ""
		if c.Name == "printful_create_draft_order" {
			ext = "coeternal-" + c.IdempotencyKey
			if len(ext) > 32 {
				ext = ext[:32] // Printful caps external ids; the intent hash prefix still identifies the call
			}
		}
		it, sum, ierr := p.item(a, "")
		if ierr != nil {
			return tools.Result{}, ierr
		}
		design = map[string]any{"design": tools.Str(a, "design"), "design_sha256": sum, "file_url": it.FileURL}
		switch c.Name {
		case "printful_shipping_rates":
			out, err = p.client.ShippingRates(r, []printful.Item{it})
		case "printful_estimate":
			out, err = p.client.EstimateCosts(r, []printful.Item{it})
		default:
			out, err = p.client.CreateDraftOrder(ext, r, []printful.Item{it})
		}
		err = p.redact(err)
	case "printful_get_order":
		out, err = p.client.Order(tools.Str(a, "order_id"))
	case "printful_delete_draft_order":
		id := tools.Str(a, "order_id")
		o, gerr := p.client.Order(id)
		if gerr != nil {
			return tools.Result{}, gerr
		}
		if st := orderStatus(o); st != "draft" {
			return tools.Result{}, fmt.Errorf("order %s is %q, not a draft; only drafts can be deleted here", id, st)
		}
		err = p.client.DeleteDraftOrder(id)
		out = map[string]any{"deleted": id}
	default:
		return tools.Result{}, fmt.Errorf("no such tool %q", c.Name)
	}
	if err != nil {
		return tools.Result{}, err
	}
	res := withhold(out)
	if len(design) > 0 {
		res = map[string]any{"printful": res, "design": design}
	}
	return tools.Result{Output: res}, nil
}

func orderStatus(o map[string]any) string {
	if d, ok := o["data"].(map[string]any); ok {
		s, _ := d["status"].(string)
		return s
	}
	s, _ := o["status"].(string)
	return s
}
