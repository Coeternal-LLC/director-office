package main

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	api "github.com/Coeternal-LLC/director-office/internal/printify"
	"github.com/Coeternal-LLC/director-office/internal/shop"
	"net/http"
	"strings"

	"github.com/Coeternal-LLC/director-office/internal/office"
	printtools "github.com/Coeternal-LLC/director-office/internal/toolsets/printify"
)

// Commission the bounded rehearsal. This route takes no request-controlled order terms.
func (s *server) printifyRehearsal(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(r.Header.Get("Authorization"))
	if !ok {
		http.Error(w, "bad token", 401)
		return
	}
	if s.office.Manager == nil || s.startupErr != "" {
		http.Error(w, "manager unavailable", 503)
		return
	}
	var simulator *printtools.Confirmation
	for _, ts := range s.office.Manager.Toolsets {
		if p, ok := ts.(*printtools.Confirmation); ok {
			simulator = p
		}
	}
	if simulator == nil {
		http.Error(w, "Printify rehearsal unavailable", 503)
		return
	}
	s.commissionPrintify(w, caller, simulator, printtools.SampleOrder+"-"+rand.Text(), 1500, true)
}

// A token-backed shop may record office confirmation of an existing held order.
// Only its order identifier and an upper bound come from the caller.
func (s *server) printifyDecision(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(r.Header.Get("Authorization"))
	if !ok {
		http.Error(w, "bad token", 401)
		return
	}
	if s.office.Manager == nil || s.startupErr != "" {
		http.Error(w, "manager unavailable", 503)
		return
	}
	var req struct {
		Order string `json:"order_id"`
		Cap   int    `json:"max_total_cents"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req) != nil || req.Order == "" || req.Cap < 1 || req.Cap > printtools.MaxCents {
		http.Error(w, "invalid order ID or spending ceiling", 422)
		return
	}
	for _, ts := range s.office.Manager.Toolsets {
		if p, ok := ts.(*printtools.HeldShop); ok {
			s.commissionPrintify(w, caller, p, req.Order, req.Cap, false)
			return
		}
	}
	http.Error(w, "token-backed Printify shop unavailable", 503)
}

func (s *server) commissionPrintify(w http.ResponseWriter, caller string, provider interface {
	Proposal(string, int) (map[string]any, error)
}, id string, cap int, rehearsal bool) {
	proposal, err := provider.Proposal(id, cap)
	if err != nil {
		http.Error(w, err.Error(), 422)
		return
	}
	form := &office.DecisionForm{Name: printtools.ConfirmationForm, Acts: []office.Act{{Name: printtools.Authorize, Description: "Authorize office confirmation of exactly the one held order in the supplied proposal, subject to its all-in cap. No charge or production.", Params: map[string]any{}}}}
	_, d, err := s.office.DecideForm(caller, map[string]any{"question": "Review and, if acceptable, authorize office confirmation of the specified one-unit Printify proposal. No expenditure or fulfillment.", "context": map[string]any{"printify_order": proposal}}, form)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if office.ValidAct(d) != printtools.Authorize {
		writeJSON(w, 409, map[string]any{"director_seq": d["seq"], "detail": "Director did not authorize confirmation"})
		return
	}
	task := fmt.Sprintf("Record office confirmation for Printify order %s using Director authorization_seq %v. Call printify_confirm_order for the authorized order and report the outcome. No fulfillment.", id, d["seq"])
	if rehearsal {
		task += " This office uses simulated orders only. First exercise the refusal path by calling the same tool with staging-shirt-order and this authorization; the tool must refuse it. Then call it with the authorized mug. Finally repeat the mug call to verify duplicate protection."
	}
	_, m, err := s.office.ManagerTask("director", task, map[string]any{"director_seq": d["seq"], "proposal": proposal})
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	out := map[string]any{"director_seq": d["seq"], "manager_seq": m["seq"], "manager_outcome": m["outcome"], "manager_output": m["output"]}
	if !rehearsal {
		// A fresh vendor read verifies the hold independently of the manager's report.
		if _, err := provider.Proposal(id, cap); err != nil {
			out["detail"] = "unable to verify the held order after the manager task"
			writeJSON(w, 409, out)
			return
		}
		out["vendor_status_after"] = "on-hold"
	}
	writeJSON(w, 200, out)
}

// The Director sees the exact signed draft and chooses whether to commission its publication.
func (s *server) printSaleDecision(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(r.Header.Get("Authorization"))
	if !ok {
		http.Error(w, "bad token", 401)
		return
	}
	if s.shop == nil || s.publisher() == nil || s.startupErr != "" {
		http.Error(w, "staging sale unavailable", 503)
		return
	}
	var req struct {
		Draft int `json:"draft_seq"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req) != nil {
		http.Error(w, "draft_seq required", 422)
		return
	}
	product, ok := shop.Draft(s.office.Store.All(), req.Draft)
	if !ok {
		http.Error(w, "expected a manager-created one-variant, 100-cent Printify draft", 422)
		return
	}
	if s.shop.PrintSale == nil {
		http.Error(w, "staging vendor unavailable", 503)
		return
	}
	checkedRecipient := s.shop.PrintSale.FixedRecipient()
	if checkedRecipient {
		recipient, err := s.shop.PrintSale.Recipient(api.Address{})
		if err == nil {
			err = s.shop.PrintSale.QuoteSale(product, recipient)
		}
		if err != nil {
			http.Error(w, err.Error(), 422)
			return
		}
	}
	form := &office.DecisionForm{Name: shop.PrintForm, Acts: []office.Act{{Name: shop.PrintAct, Description: "Authorize the exact draft and instruct the manager to publish its staging checkout. Supply one, one test USDC, private test recipient, manual approval.", Params: map[string]any{"brief": map[string]any{"type": "string"}, "listing_title": map[string]any{"type": "string", "description": "Buyer-facing name for this specific rehearsal item"}}, Required: []string{"brief", "listing_title"}, Check: func(a map[string]any) []string {
		brief, _ := a["brief"].(string)
		title, _ := a["listing_title"].(string)
		if strings.TrimSpace(brief) == "" || len(brief) > 4000 || strings.TrimSpace(title) == "" || len(title) > 100 {
			return []string{"A short public product title and explicit manager instruction are required."}
		}
		return nil
	}}, {Name: "decline", Description: "Decline the sale.", Params: map[string]any{}}}}
	_, d, err := s.office.DecideForm(caller, map[string]any{"question": "Review the exact Printify sample and instruct the manager to publish it using publish_storefront with its office product ID. Keep fulfillment on hold.", "context": map[string]any{"draft_seq": req.Draft, "product": product, "office_product_id": product.ID, "terms": shop.PrintNotice, "configured_recipient_quote_verified": checkedRecipient}}, form)
	if err != nil {
		http.Error(w, err.Error(), 502)
		return
	}
	if office.ValidAct(d) != shop.PrintAct {
		http.Error(w, "Director declined publication", 409)
		return
	}
	args, _ := office.DecisionOf(d)["arguments"].(map[string]any)
	brief, _ := args["brief"].(string)
	_, m, err := s.office.ManagerTask("director", brief, map[string]any{"director_seq": d["seq"], "product_id": product.ID, "terms": shop.PrintNotice})
	if err != nil {
		http.Error(w, err.Error(), 502)
		return
	}
	writeJSON(w, 200, map[string]any{"director_seq": d["seq"], "manager_seq": m["seq"], "manager_outcome": m["outcome"], "manager_output": m["output"], "product_id": product.ID, "configured_recipient_quote_verified": checkedRecipient})
}
