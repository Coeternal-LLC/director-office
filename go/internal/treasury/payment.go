package treasury

import (
	"encoding/json"
	"math/big"
	"net/http"
	"net/url"
	"strings"

	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
	"github.com/Coeternal-LLC/director-office/go/internal/treasury/rail"
	"github.com/Coeternal-LLC/director-office/go/internal/work"
)

// Surplus is independent evidence of quarantined funds in the same unit
// as the holding. It changes the expected inventory, never the release.
type surplus struct {
	Units  int64  `json:"units"`
	Record string `json:"record"`
}

func (s *surplus) inventory(covered int64) int64 {
	if s == nil {
		return covered
	}
	if s.Units <= 0 || s.Units > e.Max-covered || !e.Digest(s.Record) {
		return -1
	}
	return covered + s.Units
}

type payee struct {
	Purpose string `json:"purpose"`
	Address string `json:"address"`
	Terms   string `json:"terms"`
	Limit   int64  `json:"limit_micro"`
}
type paymentRoute struct {
	Wallet    rail.Binding     `json:"wallet"`
	RPC       string           `json:"rpc"`
	FeeBudget int64            `json:"max_fee_wei"`
	Payees    map[string]payee `json:"payees"`
}
type payment struct {
	Payee     string          `json:"payee"`
	Terms     string          `json:"terms"`
	Invoice   string          `json:"invoice"`
	Screening string          `json:"screening"`
	Prior     string          `json:"prior_check"`
	Work      json.RawMessage `json:"work,omitempty"`
	Units     int64           `json:"amount_micro"`
	Gas       int64           `json:"gas"`
	Nonce     int64           `json:"gas_nonce"`
	Fee       int64           `json:"max_fee_per_gas"`
	Tip       int64           `json:"max_priority_fee"`
	Start     int64           `json:"start"`
	Stop      int64           `json:"stop"`
}

func pay(j e.Job) (any, error) {
	var route paymentRoute
	var p payment
	if e.Decode(j.Routes["treasury"], &route) != nil || e.Decode(j.Body, &p) != nil {
		return nil, e.Denied
	}
	dest, ok := route.Payees[p.Payee]
	if !ok || !validPayment(j, route, p, dest) {
		return nil, e.Denied
	}
	capability := "3.2"
	roles := []string{"authority", "screening"}
	switch dest.Purpose {
	case "supplier":
		if j.Company != "spirit" || p.Work != nil || j.ID != p.Invoice {
			return nil, e.Denied
		}
	case "office_provider":
		if j.Company != "creator" || p.Work != nil || j.ID != p.Invoice {
			return nil, e.Denied
		}
		roles = append(roles, "selection")
	case "contractor":
		if p.Work == nil || !work.Obligation(j.Office, p.Work, j.ID, p.Payee, p.Terms, p.Invoice, dest.Address, p.Units) {
			return nil, e.Denied
		}
		capability = "3.7"
		roles = append(roles, "acceptance")
	default:
		return nil, e.Denied
	}
	return j.Do(capability, "pay", "usdc_micro", p.Units, roles, func(id string) (any, error) {
		w, err := rail.Open(j, "treasury", "", route.Wallet)
		if err != nil {
			return nil, err
		}
		return send(j, id, route, p, dest, w, rail.RPC{URL: route.RPC, Client: rail.Transport()})
	})
}

func validPayment(j e.Job, route paymentRoute, p payment, dest payee) bool {
	if _, err := rail.Address(dest.Address); err != nil || !e.ID(p.Payee) || !e.Digest(p.Invoice) || !e.Digest(p.Terms) ||
		!e.Digest(p.Screening) || !e.Digest(p.Prior) || p.Terms != dest.Terms || p.Units <= 0 || p.Units > dest.Limit || dest.Limit > e.Max ||
		dest.Address == route.Wallet.Gas || dest.Address == route.Wallet.Payer ||
		p.Gas < 21000 || p.Gas > 1_000_000 || p.Nonce < 0 || p.Nonce > e.Max || p.Tip <= 0 || p.Tip > p.Fee ||
		route.FeeBudget <= 0 || route.FeeBudget > e.Max || p.Fee > route.FeeBudget/p.Gas ||
		p.Start <= 0 || p.Start > j.Clock().Unix() || p.Stop <= j.Clock().Unix() || p.Stop-p.Start > 300 {
		return false
	}
	for _, proof := range j.Proofs {
		if p.Stop > proof.Until {
			return false
		}
	}
	return true
}

func send(j e.Job, id string, route paymentRoute, p payment, dest payee, w *rail.Wallet, rpc rail.RPC) (any, error) {
	purpose := "treasury"
	if j.Op == "settlement" {
		purpose = "settlement"
	}
	a, err := rail.Authorization(w.Payer, dest.Address, p.Units, p.Start, p.Stop, rail.Nonce(j, purpose, w.Payer.Hex()))
	if err != nil || rpc.Funded(j.Context, a) != nil {
		return nil, e.Denied
	}
	// Only the isolated fee payer can send a transaction. No signed authorization
	// is disclosed to an estimator. All funds in its wallet count as exposure.
	for _, tag := range []string{"latest", "pending"} {
		n, err := rpc.Quantity(j.Context, "eth_getTransactionCount", w.Gas.Hex(), tag)
		if err != nil || n != uint64(p.Nonce) {
			return nil, e.Denied
		}
	}
	amount, err := rpc.Quantity(j.Context, "eth_getBalance", w.Gas.Hex(), "latest")
	if err != nil || amount > uint64(route.FeeBudget) || amount < uint64(p.Gas*p.Fee) {
		return nil, e.Denied
	}
	token, _ := eth.ParseAddress(rail.Token)
	tx := &eth.Tx{ChainID: rail.Chain, Nonce: uint64(p.Nonce), Gas: uint64(p.Gas), To: token,
		MaxPriorityFeePerGas: big.NewInt(p.Tip), MaxFeePerGas: big.NewInt(p.Fee), Value: new(big.Int), Data: a.Calldata()}
	raw, hash, err := w.Gas.Sign(tx)
	if err != nil {
		return nil, e.Denied
	}
	defer clear(raw)
	if j.Current(id) != nil || j.Clock().Unix() >= p.Stop || j.Clock().Unix() < p.Start {
		return nil, e.Denied
	}
	var observed string
	if rpc.Call(j.Context, "eth_sendRawTransaction", []any{eth.Hex(raw)}, &observed) != nil || observed != eth.Hex(hash) {
		return nil, e.Uncertain
	}
	return map[string]any{"status": "submitted", "transaction": observed, "authorization": eth.Hex(a.Nonce[:]), "fee_cap_wei": route.FeeBudget}, nil
}

type paidRoute struct {
	Wallet   rail.Binding  `json:"wallet"`
	Resource rail.Resource `json:"resource"`
	Payee    string        `json:"payee"`
	Limit    int64         `json:"limit_micro"`
}

type purchase struct {
	Units     int64  `json:"amount_micro"`
	Screening string `json:"screening"`
}

func buy(j e.Job) (any, error) {
	var route paidRoute
	var x purchase
	if e.Decode(j.Routes["x402"], &route) != nil || e.Decode(j.Body, &x) != nil || j.Company != "spirit" || !e.Digest(x.Screening) ||
		x.Units <= 0 || x.Units > route.Limit || route.Resource.MIME != "application/json" || strings.TrimSpace(route.Resource.Description) == "" {
		return nil, e.Denied
	}
	u, err := url.Parse(route.Resource.URL)
	if err != nil || u.User != nil || u.Fragment != "" || !rail.Origin(u.Scheme+"://"+u.Host) {
		return nil, e.Denied
	}
	if _, err := rail.Address(route.Payee); err != nil || route.Payee == route.Wallet.Payer {
		return nil, e.Denied
	}
	return j.Do("3.3", "request", "usdc_micro", x.Units, []string{"authority", "screening"}, func(id string) (any, error) {
		w, err := rail.Open(j, "x402", u.Scheme+"://"+u.Host, route.Wallet)
		if err != nil {
			return nil, err
		}
		return rail.PaidJSON(j, id, rail.Transport(), w.Payer, "GET", route.Resource, route.Payee, x.Units, "x402", rail.RPC{})
	})
}

type observation struct {
	Payee       string     `json:"payee"`
	Obligation  string     `json:"obligation"`
	Units       int64      `json:"amount_micro"`
	Tx          string     `json:"transaction,omitempty"`
	Rail        string     `json:"rail,omitempty"`
	Reservation string     `json:"reservation,omitempty"`
	Original    *e.Request `json:"original,omitempty"`
}

func observe(j e.Job) (any, error) { return observeUsing(j, rail.Transport()) }

func observeUsing(j e.Job, client *http.Client) (any, error) {
	var route paymentRoute
	var x observation
	if e.Decode(j.Routes["treasury"], &route) != nil {
		return nil, e.Denied
	}
	if j.Op == "custody" {
		if string(j.Body) != "{}" {
			return nil, e.Denied
		}
		return j.Do("3.1", "attest", "", 0, []string{"authority"}, func(id string) (any, error) {
			w, err := rail.Open(j, "treasury", "", route.Wallet)
			if err != nil {
				return nil, err
			}
			return map[string]any{"payer": w.Payer.Hex(), "gas": w.Gas.Hex(), "quote": w.Quote, "scope": j.Pin}, nil
		})
	}
	if e.Decode(j.Body, &x) != nil || !e.ID(x.Obligation) || x.Units <= 0 || x.Units > e.Max {
		return nil, e.Denied
	}
	cap, purpose, payer := "3.2", "treasury", route.Wallet.Payer
	dest := route.Payees[x.Payee]
	switch x.Rail {
	case "", "treasury":
		if dest.Purpose == "contractor" {
			cap = "3.7"
		}
	case "x402":
		var paid paidRoute
		if e.Decode(j.Routes["x402"], &paid) != nil || paid.Payee != x.Payee || j.Company != "spirit" {
			return nil, e.Denied
		}
		cap, purpose, payer = "3.3", "x402", paid.Wallet.Payer
		dest = payee{Address: paid.Payee, Limit: paid.Limit}
	default:
		return nil, e.Denied
	}
	if _, err := rail.Address(dest.Address); err != nil || payer == dest.Address || x.Units > dest.Limit {
		return nil, e.Denied
	}
	original := j
	original.ID = x.Obligation
	nonce := rail.Nonce(original, purpose, payer)
	rpc := rail.RPC{URL: route.RPC, Client: client}
	if x.Original != nil {
		var witness struct {
			RPC string `json:"rpc"`
		}
		limit := x.authorityDeadline(j, purpose)
		if x.Tx != "" || limit <= 0 || e.Decode(j.Routes["payment_witness"], &witness) != nil {
			return nil, e.Denied
		}
		a, err := url.Parse(route.RPC)
		b, err2 := url.Parse(witness.RPC)
		if err != nil || err2 != nil || strings.EqualFold(strings.TrimSuffix(a.Hostname(), "."), strings.TrimSuffix(b.Hostname(), ".")) {
			return nil, e.Denied
		}
		return j.Do(cap, "reconcile", "", 0, []string{"observer", "review"}, func(id string) (any, error) {
			block, err := rpc.UnusedAfter(j.Context, payer, nonce, limit)
			if err != nil {
				return nil, e.Uncertain
			}
			second := rail.RPC{URL: witness.RPC, Client: client}
			other, err := second.UnusedAfter(j.Context, payer, nonce, limit)
			if err != nil || block != other || j.Current(id) != nil {
				return nil, e.Uncertain
			}
			return map[string]any{"status": "unused_after_deadline", "block": block, "deadline": limit, "obligation": x.Obligation, "reservation": x.Reservation}, nil
		})
	}
	if !rail.TxID(x.Tx) || x.Reservation != "" {
		return nil, e.Denied
	}
	return j.Do(cap, "reconcile", "", 0, []string{"observer"}, func(id string) (any, error) {
		if rpc.Finalized(j.Context, x.Tx, payer, dest.Address, x.Units, nonce) != nil || j.Current(id) != nil {
			return nil, e.Uncertain
		}
		return map[string]any{"status": "finalized", "transaction": x.Tx, "amount_micro": x.Units, "obligation": x.Obligation}, nil
	})
}

// Every dispatched authorization expired no later than its signed authority.
// The observer and reviewer link that archival request to the reservation.
// This observation never releases a reservation or permits a second payment.
func (x observation) authorityDeadline(j e.Job, purpose string) int64 {
	r := *x.Original
	if !e.Digest(x.Reservation) || r.ID != x.Obligation {
		return 0
	}
	var p payment
	if purpose == "x402" {
		var v purchase
		if r.Op != "x402" || e.Decode(r.Body, &v) != nil || v.Units != x.Units || !e.Digest(v.Screening) {
			return 0
		}
	} else if r.Op != "pay" || e.Decode(r.Body, &p) != nil || p.Units != x.Units || p.Payee != x.Payee || p.Stop <= 0 {
		return 0
	}
	for _, proof := range r.Proofs {
		if proof.Role != "authority" {
			continue
		}
		statement, err := j.Statement(r, proof)
		if err != nil || !e.Digest(proof.Record) || proof.Issued <= 0 || proof.Until <= proof.Issued ||
			proof.Until > proof.Issued+300 || proof.Until >= j.Clock().Unix() || p.Stop > proof.Until ||
			j.Verify(proof.Role, "obligation", statement, proof.Signature) != nil {
			return 0
		}
		return proof.Until
	}
	return 0
}
