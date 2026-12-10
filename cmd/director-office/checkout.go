package main

import (
	"encoding/hex"
	"github.com/Coeternal-LLC/director-office/internal/eth"
	"math/big"

	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"

	"net/http"
	"reflect"

	"strconv"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/internal/office"
	"github.com/Coeternal-LLC/director-office/internal/toolsets/storefront"
)

//go:embed checkout.html
var checkoutPage []byte

//go:embed checkout.js
var checkoutJS []byte

func (s *server) checkoutOpen(w http.ResponseWriter) bool {
	if !s.shopReady(w) {
		return false
	}
	if storefront.Frozen(s.office.Store.All()) {
		writeJSON(w, 503, map[string]any{"detail": "The Director has closed checkout."})
		return false
	}
	return true
}
func (s *server) checkout(w http.ResponseWriter, r *http.Request) {
	if !s.checkoutOpen(w) {
		return
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(checkoutPage)
}

func enc(v any) string { b, _ := json.Marshal(v); return base64.StdEncoding.EncodeToString(b) }
func (s *server) payment(w http.ResponseWriter, r *http.Request) {
	if !s.checkoutOpen(w) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	id := r.PathValue("id")
	token := r.Header.Get("X-Order-Token")
	if token == "" {
		http.Error(w, "buyer receipt required", 401)
		return
	}
	view, err := s.shop.Order(id, token)
	if err != nil {
		shopError(w, err)
		return
	}
	if view["status"] == "issued" || view["status"] == "on-hold" {
		writeJSON(w, 200, view)
		return
	}
	expires, err := time.Parse(time.RFC3339, fmt.Sprint(view["expires_at"]))
	remaining := int(time.Until(expires).Seconds())
	if err != nil || remaining <= 0 || view["status"] != "awaiting payment" {
		http.Error(w, "order is closed", 410)
		return
	}
	pay := view["pay"].(map[string]any)
	// Stable across retries. The authorization itself must expire by the order deadline.
	req := map[string]any{"scheme": "exact", "network": "eip155:84532", "asset": pay["token"], "amount": pay["amount_base_units"], "payTo": pay["to"], "maxTimeoutSeconds": 300, "extra": map[string]any{"name": "USDC", "version": "2"}}
	resource := map[string]any{"url": storefront.Origin + r.URL.Path, "description": view["product"].(map[string]any)["title"], "mimeType": "application/json"}
	nonce := fmt.Sprintf("0x%x", office.OrderNonce(id))
	raw := r.Header.Get("PAYMENT-SIGNATURE")
	if raw == "" {
		w.Header().Set("PAYMENT-REQUIRED", enc(map[string]any{"x402Version": 2, "resource": resource, "accepts": []any{req}}))
		writeJSON(w, 402, map[string]any{"expires_at": expires, "nonce": nonce})
		return
	}
	payload, err := base64.StdEncoding.DecodeString(raw)
	var signed map[string]any
	if err != nil || len(payload) > 16384 || json.Unmarshal(payload, &signed) != nil || signed["x402Version"] != float64(2) {
		http.Error(w, "invalid payment payload", 400)
		return
	}
	accepted, _ := signed["accepted"].(map[string]any)
	normalized, _ := json.Marshal(req)
	var expected map[string]any
	json.Unmarshal(normalized, &expected)
	p, _ := signed["payload"].(map[string]any)
	auth, _ := p["authorization"].(map[string]any)
	before, _ := strconv.ParseInt(fmt.Sprint(auth["validBefore"]), 10, 64)
	if !reflect.DeepEqual(accepted, expected) || !strings.EqualFold(fmt.Sprint(auth["to"]), fmt.Sprint(pay["to"])) || auth["value"] != pay["amount_base_units"] || auth["nonce"] != nonce || before > expires.Unix() || before <= time.Now().Unix() {
		http.Error(w, "authorization does not match order", 422)
		return
	}
	from, fromErr := eth.ParseAddress(fmt.Sprint(auth["from"]))
	to, toErr := eth.ParseAddress(fmt.Sprint(pay["to"]))
	value, ok := new(big.Int).SetString(fmt.Sprint(pay["amount_base_units"]), 10)
	sig, err := hex.DecodeString(strings.TrimPrefix(fmt.Sprint(p["signature"]), "0x"))
	if fromErr != nil || toErr != nil || !ok || err != nil || len(sig) != 65 || auth["validAfter"] != "0" {
		http.Error(w, "invalid USDC authorization", 422)
		return
	}
	a := &eth.TransferAuthorization{From: from, To: to, Value: value, Nonce: office.OrderNonce(id), ValidBefore: big.NewInt(before), ValidAfter: new(big.Int), V: sig[64]}
	if a.V < 2 {
		a.V += 27
	}
	if a.V != 27 && a.V != 28 {
		http.Error(w, "invalid signature recovery ID", 422)
		return
	}
	copy(a.R[:], sig[:32])
	copy(a.S[:], sig[32:64])
	hash, err := s.shop.SettleOrder(id, a)
	if err != nil && hash == "" {
		shopError(w, err)
		return
	}
	// Receipt polling is outside the treasury lock. Other purchasers can submit immediately.
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		receipt, readErr := s.shop.RPC.Receipt(hash)
		if readErr == nil && receipt != nil {
			if receipt.Status != "0x1" {
				http.Error(w, "treasury transaction reverted; check order status", 422)
				return
			}
			out := map[string]any{"success": true, "transaction": hash, "network": req["network"], "payer": eth.ChecksumAddress(from)}
			w.Header().Set("PAYMENT-RESPONSE", enc(out))
			writeJSON(w, 200, out)
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(time.Second):
		}
	}
	writeJSON(w, 202, map[string]any{"status": "payment pending confirmation", "transaction": hash})
}

func (s *server) storeDecision(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(r.Header.Get("Authorization"))
	if !ok {
		http.Error(w, "bad token", 401)
		return
	}
	if s.shop == nil || s.office.Manager == nil || s.startupErr != "" {
		http.Error(w, "staging shop or manager unavailable", 503)
		return
	}
	pub := s.publisher()
	if pub == nil {
		http.Error(w, "storefront publisher not configured", 503)
		return
	}
	var b struct{ Question string }
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&b) != nil || strings.TrimSpace(b.Question) == "" {
		http.Error(w, "question required", 400)
		return
	}
	form := &office.DecisionForm{Name: storefront.Form, Acts: []office.Act{
		{Name: "instruct_manager", Description: "Instruct the manager to prepare or publish the requested staging product within the available tools.", Params: map[string]any{"brief": map[string]any{"type": "string"}}, Required: []string{"brief"}, Check: func(a map[string]any) []string {
			v, _ := a["brief"].(string)
			if strings.TrimSpace(v) == "" || len(v) > 4000 {
				return []string{"brief must be 1 to 4000 bytes"}
			}
			return nil
		}},
		{Name: "freeze_storefront", Description: "Immediately close new purchases and publish the maintenance page.", Params: map[string]any{}}}}
	_, d, err := s.office.DecideForm(caller, map[string]any{"question": b.Question, "context": map[string]any{"products": s.shop.Products()}}, form)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	out := map[string]any{"director_seq": d["seq"], "director_output": d["output"]}
	switch office.ValidAct(d) {
	case "freeze_storefront":
		v, e := pub.Maintenance()
		err = e
		out["maintenance"] = v.Output
	case "instruct_manager":
		args := office.DecisionOf(d)["arguments"].(map[string]any)
		_, result, e := s.office.ManagerTask("director", args["brief"].(string), map[string]any{"director_seq": d["seq"], "director_hash": d["entry_sha256"]})
		err = e
		if result != nil {
			out["manager_seq"] = result["seq"]
			out["manager_outcome"] = result["outcome"]
			out["manager_output"] = result["output"]
		}
	}
	if err != nil {
		out["error"] = err.Error()
		writeJSON(w, 502, out)
		return
	}
	writeJSON(w, 200, out)
}

func (s *server) publisher() *storefront.Publisher {
	if s.office.Manager != nil {
		for _, toolset := range s.office.Manager.Toolsets {
			if p, ok := toolset.(*storefront.Publisher); ok {
				return p
			}
		}
	}
	return nil
}
