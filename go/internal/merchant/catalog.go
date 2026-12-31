package merchant

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"

	"github.com/Coeternal-LLC/director-office/go/internal/action"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/printify"
)

type search struct {
	Action    string `json:"action"`
	Nonce     string `json:"nonce"`
	Query     string `json:"query,omitempty"`
	Blueprint int64  `json:"blueprint_id,omitempty"`
	Provider  int64  `json:"print_provider_id,omitempty"`
	Product   string `json:"product_id,omitempty"`
}

func (s *service) catalog(ctx context.Context, raw json.RawMessage, run action.Run) (any, error) {
	var q search
	if s.printer == nil || !exact(raw, &q) || !slug.MatchString(q.Nonce) || q.Blueprint < 0 || q.Provider < 0 || q.Blueprint >= 1<<53 || q.Provider >= 1<<53 {
		return nil, denied
	}
	p := action.Plan{Company: "spirit", Account: s.printer.Shop, Capability: "2.2", Operation: q.Action, Payload: q}
	if q.Action == "mockups" {
		p.Capability = "2.3"
	}
	return run(p, func(id string) (any, error) {
		if action.Check(ctx, id) != nil {
			return nil, denied
		}
		switch {
		case q.Action == "mockups" && slug.MatchString(q.Product) && q.Query == "" && q.Blueprint == 0 && q.Provider == 0:
			return s.mockups(q.Product)
		case q.Action == "catalog" && q.Blueprint > 0 && q.Query == "" && q.Product == "":
			if q.Provider == 0 {
				return s.printer.PrintProviders(q.Blueprint)
			}
			return s.printer.Variants(q.Blueprint, q.Provider)
		case q.Action == "catalog" && q.Blueprint == 0 && q.Provider == 0 && q.Product == "" && strings.TrimSpace(q.Query) != "" && len(q.Query) < 200:
			rows, err := s.printer.Blueprints()
			if err != nil {
				return nil, uncertain
			}
			results := []object{}
			for _, r := range rows {
				m, _ := r.(object)
				fields := strings.ToLower(entry.Str(m["title"]) + " " + entry.Str(m["brand"]) + " " + entry.Str(m["model"]))
				if strings.Contains(fields, strings.ToLower(q.Query)) {
					results = append(results, object{"id": m["id"], "title": m["title"], "brand": m["brand"], "model": m["model"]})
					if len(results) == 25 {
						break
					}
				}
			}
			return results, nil
		}
		return nil, denied
	})
}

type product struct {
	Action      string `json:"action"`
	Design      string `json:"design"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Price       int64  `json:"price_cents"`
	Variant     int64  `json:"variant_id"`
	Blueprint   int64  `json:"blueprint_id"`
	Provider    int64  `json:"print_provider_id"`
	Position    string `json:"position"`
}

func (s *service) product(ctx context.Context, raw json.RawMessage, run action.Run) (any, error) {
	var q product
	if s.studio == nil || s.printer == nil || !exact(raw, &q) || !digest.MatchString(q.Design) || strings.TrimSpace(q.Title) == "" || len(q.Title) > 140 || len(q.Description) > 4096 || !slug.MatchString(q.Position) ||
		min(q.Price, q.Blueprint, q.Variant, q.Provider) < 1 || max(q.Price, q.Blueprint, q.Variant, q.Provider) >= 1<<53 {
		return nil, denied
	}
	key, _ := jcs.Hash([]any{"coeternal/art-product/v1", s.printer.Shop, q})
	return run(action.Plan{Capability: "2.3", Company: "spirit", Account: s.printer.Shop, Operation: q.Action, Payload: q, Key: key}, func(id string) (any, error) {
		a, err := s.studio.load(q.Design)
		if err != nil || action.Check(ctx, id) != nil {
			return nil, denied
		}
		img, err := s.printer.UploadImage(a.SHA+".png", base64.StdEncoding.EncodeToString(a.PNG))
		imageID := entry.Str(img["id"])
		if err != nil || !slug.MatchString(imageID) || action.Check(ctx, id) != nil {
			return nil, uncertain
		}
		out, err := s.printer.CreateProduct(printify.ProductRequest{Title: q.Title, Description: q.Description, PriceCents: q.Price, VariantIDs: []int64{q.Variant}, Blueprint: q.Blueprint, Provider: q.Provider, Position: q.Position, ImageID: imageID})
		productID := entry.Str(out["id"])
		if err != nil || !slug.MatchString(productID) || out["visible"] != false {
			return nil, uncertain
		}
		return object{"product_id": productID, "image_id": imageID, "design": q.Design, "visible": false}, nil
	})
}
func (s *service) mockups(productID string) (object, error) {
	v, err := s.printer.Product(productID)
	if err != nil || v["id"] != productID {
		return nil, uncertain
	}
	rows, _ := v["images"].([]any)
	links := []string{}
	for _, r := range rows[:min(len(rows), 12)] {
		row, _ := r.(object)
		u, err := url.Parse(entry.Str(row["src"]))
		if err != nil || u.User != nil || u.Scheme != "https" || u.Host == "" {
			return nil, uncertain
		}
		links = append(links, u.String())
	}
	return object{"id": productID, "mockups": links, "visible": v["visible"]}, nil
}
