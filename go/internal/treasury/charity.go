package treasury

import (
	"bytes"
	"math/big"
	"strings"

	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
	"github.com/Coeternal-LLC/director-office/go/internal/treasury/rail"
)

// Endaoment V2 Org only. An independently credited beneficiary is distinct
// from an intermediary donation. No allowance or transaction is signed here.
type charity struct {
	RPC          string `json:"rpc"`
	Payer        string `json:"payer"`
	Org          string `json:"organization"`
	OrgID        string `json:"organization_id"`
	OrgCode      string `json:"organization_sha256"`
	Registry     string `json:"registry"`
	RegistryCode string `json:"registry_sha256"`
	Treasury     string `json:"fee_treasury"`
	Identity     string `json:"identity_evidence"`
	Fee          int64  `json:"fee_bps"`
	Gas          int64  `json:"gas_limit_wei"`
}
type donation struct {
	Surplus  *surplus  `json:"surplus,omitempty"`
	Gross    int64     `json:"gross_micro"`
	Tx       *envelope `json:"signed,omitempty"`
	Approval string    `json:"approval,omitempty"`
	Donation string    `json:"donation,omitempty"`
	Receipt  string    `json:"receipt,omitempty"`
}

func (r charity) handle(j e.Job, a allocation, d donation) (any, error) {
	seen := map[string]bool{}
	for _, s := range []string{r.Payer, r.Org, r.Registry, r.Treasury} {
		if _, err := rail.Address(s); err != nil || seen[s] {
			return nil, e.Denied
		}
		seen[s] = true
	}
	if !e.Digest(r.OrgCode) || !e.Digest(r.RegistryCode) || !e.Digest(r.Identity) || !rail.TxID(r.OrgID) || r.Fee < 0 || r.Fee >= 10000 ||
		r.Gas <= 0 || r.Gas > e.Max || d.Gross <= 0 || d.Gross > e.Max || a.Shares[j.Company] > e.Max/10000 {
		return nil, e.Denied
	}
	net := a.Shares[j.Company] * 10000
	minimum := new(big.Int).Mul(big.NewInt(net-1), big.NewInt(10000))
	minimum.Quo(minimum, big.NewInt(10000-r.Fee))
	if minimum.Cmp(big.NewInt(d.Gross-1)) != 0 {
		return nil, e.Denied
	}
	roles := []string{"spirit", "creator", "witness", "review"}
	if d.Surplus != nil {
		if d.Surplus.inventory(d.Gross) < 0 || (j.Op != "gift_approve" && j.Op != "gift_donate") {
			return nil, e.Denied
		}
		roles = append(roles, "observer")
	}
	unit, cost := "", int64(0)
	if j.Op != "gift_credit" && (d.Receipt != "" || d.Donation != "" || !d.Tx.valid(r.Gas)) {
		return nil, e.Denied
	}
	switch j.Op {
	case "gift_approve":
		if d.Approval != "" {
			return nil, e.Denied
		}
		unit, cost = "allowance_micro", d.Gross
	case "gift_donate":
		if !rail.TxID(d.Approval) {
			return nil, e.Denied
		}
		unit, cost = "usdc_micro", d.Gross
	case "gift_revoke":
		if d.Approval != "" {
			return nil, e.Denied
		}
		unit, cost = "wei", r.Gas
	case "gift_credit":
		if !rail.TxID(d.Donation) || d.Approval != "" || !e.Digest(d.Receipt) || d.Tx != nil {
			return nil, e.Denied
		}
		roles = append(roles, "beneficiary")
	default:
		return nil, e.Denied
	}
	return j.Do("3.8", j.Op, unit, cost, roles, func(id string) (any, error) {
		return r.execute(j, id, rail.RPC{URL: r.RPC, Client: rail.Transport()}, d, net, a.Deadline)
	})
}
func (r charity) execute(j e.Job, id string, rpc rail.RPC, d donation, net, deadline int64) (any, error) {
	ctx := j.Context
	if rpc.VerifyAsset(ctx) != nil {
		return nil, e.Denied
	}
	check := func(to, method string, want []byte, args ...[]byte) bool {
		var out string
		data := join(sel(method), join(args...))
		return rpc.Call(ctx, "eth_call", []any{map[string]string{"to": to, "data": eth.Hex(data)}, "latest"}, &out) == nil && bytes.Equal(unhex(out), want)
	}
	org, payer := address(r.Org), address(r.Payer)
	allowance := d.Gross
	if j.Op == "gift_approve" || j.Op == "gift_credit" {
		allowance = 0
	}
	if !check(rail.Token, "allowance(address,address)", word(allowance), payer, org) {
		return nil, e.Denied
	}
	// Removal remains possible after expiry or a changed entity.
	if j.Op == "gift_revoke" {
		return d.Tx.dispatch(j, id, rpc, rail.Chain, 0, r.Gas, r.Payer, rail.Token, join(sel("approve(address,uint256)"), org, word(0)), eth.Hex(word(1)))
	}
	if j.Op == "gift_credit" {
		var rec rail.Receipt
		if rpc.Canonical(ctx, d.Donation, &rec) != nil || !r.match(rec, d.Gross, net) {
			return nil, e.Uncertain
		}
		return map[string]any{"status": "credited", "net_micro": net, "transaction": d.Donation, "beneficiary_receipt": d.Receipt}, nil
	}
	for _, pair := range [][2]string{{r.Org, r.OrgCode}, {r.Registry, r.RegistryCode}} {
		var code string
		if rpc.Call(ctx, "eth_getCode", []any{pair[0], "latest"}, &code) != nil || len(unhex(code)) == 0 || e.SHA(unhex(code)) != pair[1] {
			return nil, e.Denied
		}
	}
	if !check(r.Org, "entityType()", word(1)) || !check(r.Org, "orgId()", unhex(r.OrgID)) ||
		!check(r.Org, "registry()", address(r.Registry)) || !check(r.Org, "baseToken()", address(rail.Token)) ||
		!check(r.Registry, "baseToken()", address(rail.Token)) || !check(r.Registry, "treasury()", address(r.Treasury)) ||
		!check(r.Registry, "isActiveEntity(address)", word(1), org) || !check(r.Registry, "getDonationFee(address)", word(r.Fee), org) ||
		rpc.Inventory(ctx, r.Payer, d.Surplus.inventory(d.Gross)) != nil {
		return nil, e.Denied
	}
	to, data, expect := rail.Token, join(sel("approve(address,uint256)"), org, word(d.Gross)), eth.Hex(word(1))
	if j.Op == "gift_donate" {
		var rec rail.Receipt
		if rpc.Canonical(ctx, d.Approval, &rec) != nil {
			return nil, e.Uncertain
		}
		if _, err := event(rec, rail.Token, "Approval(address,address,uint256)", []string{eth.Hex(payer), eth.Hex(org)}, word(d.Gross)); err != nil {
			return nil, e.Uncertain
		}
		to, data, expect = r.Org, join(sel("donate(uint256)"), word(d.Gross)), "0x"
	}
	// The final dispatch rechecks proofs after simulation. Keep all proof
	// deadlines inside the donation window so the check covers both.
	for _, p := range j.Proofs {
		if p.Until > deadline {
			return nil, e.Denied
		}
	}
	return d.Tx.dispatch(j, id, rpc, rail.Chain, 0, r.Gas, r.Payer, to, data, expect)
}
func (r charity) match(rec rail.Receipt, gross, net int64) bool {
	payer, org := eth.Hex(address(r.Payer)), eth.Hex(address(r.Org))
	_, err := event(rec, r.Org, "EntityDonationReceived(address,address,address,uint256,uint256,uint256)",
		[]string{payer, org, eth.Hex(address(rail.Token))}, join(word(gross), word(gross), word(gross-net)))
	if err != nil {
		return false
	}
	sent, fees := 0, 0
	for _, log := range rec.Logs {
		if !strings.EqualFold(log.Address, rail.Token) || len(log.Topics) != 3 || log.Topics[0] != eth.TransferTopic || log.Topics[1] != payer {
			continue
		}
		switch {
		case log.Topics[2] == org && log.Data == eth.Hex(word(net)):
			sent++
		case log.Topics[2] == eth.Hex(address(r.Treasury)) && log.Data == eth.Hex(word(gross-net)):
			fees++
		default:
			return false
		}
	}
	return sent == 1 && (fees == 1 || gross == net && fees == 0)
}
