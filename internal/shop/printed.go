package shop

import (
	"fmt"
	"github.com/Coeternal-LLC/director-office/internal/entry"
	"net/url"
	"strings"
)

const PrintForm = "Staging Printify product sale"
const PrintAct = "authorize_and_publish_print"
const PrintDraft = "manager tool: printify_create_product"
const PrintNotice = "Staging rehearsal. One item for 1.00 test USDC on Base Sepolia. Payment creates a Printify order for the test recipient. Fulfillment stays on hold."

func Draft(all []entry.Entry, seq int) (Product, bool) {
	if seq < 0 || seq >= len(all) {
		return Product{}, false
	}
	e := all[seq]
	if e["action"] != PrintDraft || e["kind"] != "result" || e["role"] != "manager" || e["outcome"] != "success" {
		return Product{}, false
	}
	output, _ := e["output"].(map[string]any)
	result, _ := output["result"].(map[string]any)
	prod, _ := result["product"].(map[string]any)
	vs, _ := prod["variants"].([]any)
	if len(vs) != 1 {
		return Product{}, false
	}
	v, _ := vs[0].(map[string]any)
	variant, ok := entry.Int(v["id"])
	id, title := entry.Str(prod["id"]), entry.Str(prod["title"])
	if !ok || variant < 1 || id == "" || title == "" || v["price"] != float64(100) {
		return Product{}, false
	}
	var mockup string
	images, _ := prod["mockups"].([]any)
	for _, img := range images {
		m, _ := img.(map[string]any)
		u, err := url.Parse(entry.Str(m["src"]))
		if err == nil && u.Scheme == "https" && u.Host == "images-api.printify.com" && u.User == nil && strings.HasPrefix(u.Path, "/mockup/"+id+"/") {
			mockup = u.String()
			break
		}
	}
	return Product{Mockup: mockup, ID: fmt.Sprintf("print-%d", seq), Title: title, VendorID: id, Variant: int64(variant), MaxSupply: 1, PriceCents: 100, ProductSeq: int64(seq)}, true
}

func authorizedDraft(all []entry.Entry, e entry.Entry) (Product, bool) {
	if e["role"] != "director" || e["action"] != "Director call" || e["kind"] != "result" || e["outcome"] != "success" {
		return Product{}, false
	}
	out, _ := e["output"].(map[string]any)
	d, _ := out["decision"].(map[string]any)
	if d["form"] != PrintForm || d["status"] != "valid" || d["act"] != PrintAct {
		return Product{}, false
	}
	ref, _ := e["refers_to"].(map[string]any)
	i, ok := entry.Int(ref["seq"])
	seq, valid := entry.Int(e["seq"])
	if !ok || !valid || i >= seq || i >= len(all) || ref["relation"] != "completes" {
		return Product{}, false
	}
	in, _ := all[i]["input"].(map[string]any)
	form, _ := in["decision_form"].(map[string]any)
	req, _ := in["request"].(map[string]any)
	ctx, _ := req["context"].(map[string]any)
	draft, ok := entry.Int(ctx["draft_seq"])
	if !ok || draft >= i || form["name"] != PrintForm {
		return Product{}, false
	}
	p, ok := Draft(all, draft)
	args, _ := d["arguments"].(map[string]any)
	if title := strings.TrimSpace(entry.Str(args["listing_title"])); title != "" && len(title) <= 100 {
		p.Title = title
	}
	p.AuthorizationSeq = int64(seq)
	return p, ok
}
