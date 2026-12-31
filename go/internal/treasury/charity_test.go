package treasury

import (
	"encoding/json"
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/action"
	"github.com/Coeternal-LLC/director-office/go/internal/eth"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/treasury/rail"
)

func TestDonationApprovalSeparateFromNetCredit(t *testing.T) {
	l := testLab(t)
	lot1 := lot{"one", 25000100, 0, digest("title")}
	a := allocation{snapshot{At: 990, Statements: []statement{{"spirit", 990, lot1.Cents, digest("spirit"), []lot{lot1}}, {"trust", 990, 0, digest("bank"), nil}, {"creator", 990, 0, digest("creator"), nil}}},
		"27-1661997", map[string]int64{"spirit": 100, "creator": 0, "trust": 0}, 1200}
	pin, _ := jcs.Hash(a)
	c := charity{"https://approved.test", account(1).Hex(), account(2).Hex(), topic("org"), digest("contract"), account(3).Hex(), digest("registry"), account(4).Hex(), digest("identity"), 100, 300000}
	l.Routes["gift"] = raw(map[string]any{"id": "one", "plan": pin, "base": c, "beneficiary": a.Beneficiary, "timing": digest("timing"), "allocation": digest("allocation")})
	d := donation{Gross: 1010101, Tx: &envelope{100000, 2, 1, 1, 0, topic("r"), topic("s"), topic("tx")}}
	prepare := func(op string, extra ...string) error {
		j := l.job(op, "one", map[string]any{"plan": a, "prior": digest("prior"), "wire": d}, append([]string{"spirit", "creator", "witness", "review"}, extra...)...)
		j.Run = func(p action.Plan, _ func(string) (any, error)) (any, error) {
			if p.Capability != "3.8" || p.Operation != op {
				t.Fatal("different donation")
			}
			return nil, nil
		}
		_, err := gift(j)
		return err
	}
	if prepare("gift_approve") != nil || prepare("gift_donate") == nil {
		t.Fatal("unapproved donation")
	}
	d.Surplus = &surplus{Units: 1, Record: digest("held separately")}
	if prepare("gift_approve") == nil || prepare("gift_approve", "observer") != nil {
		t.Fatal("surplus requires an observer")
	}
	d.Surplus.Units = -1
	if prepare("gift_approve", "observer") == nil {
		t.Fatal("negative surplus concealed a shortfall")
	}
	d.Surplus = nil
	d.Approval = topic("approval")
	if err := prepare("gift_donate"); err != nil {
		t.Fatal(err)
	}
	d.Gross++
	if prepare("gift_donate") == nil {
		t.Fatal("overpayment")
	}
	d = donation{Gross: 1010101, Donation: topic("tx"), Receipt: digest("receipt")}
	if prepare("gift_credit") == nil || prepare("gift_credit", "beneficiary") != nil {
		t.Fatal("missing beneficiary evidence")
	}
	from, org := eth.Hex(address(c.Payer)), eth.Hex(address(c.Org))
	logs := []logFixture{
		{c.Org, []string{topic("EntityDonationReceived(address,address,address,uint256,uint256,uint256)"), from, org, eth.Hex(address(rail.Token))}, join(word(d.Gross), word(d.Gross), word(10101))},
		{rail.Token, []string{eth.TransferTopic, from, org}, word(1000000)},
		{rail.Token, []string{eth.TransferTopic, from, eth.Hex(address(c.Treasury))}, word(10101)}}
	rpc := stubRPC(t, func(m string, ps []json.RawMessage) (any, error) {
		switch m {
		case "eth_chainId":
			return "0x2105", nil
		case "eth_call":
			var q map[string]string
			if json.Unmarshal(ps[0], &q) != nil {
				t.Fatal(m)
			}
			switch q["data"][:10] {
			case eth.Hex(sel("decimals()")):
				return eth.Hex(word(6)), nil
			case eth.Hex(sel("allowance(address,address)")):
				return eth.Hex(word(0)), nil
			default:
				token, _ := eth.ParseAddress(rail.Token)
				return eth.Hex(eth.DomainSeparator("USD Coin", "2", 8453, token)), nil
			}
		default:
			return canonical(t, d.Donation, 3, logs, m, ps)
		}
	})
	j := l.job("gift_credit", "one", a)
	if _, err := c.execute(j, "one", rpc, d, 1000000, 1200); err != nil {
		t.Fatal(err)
	}
	logs[1].body = word(999999)
	if _, err := c.execute(j, "one", rpc, d, 1000000, 1200); err == nil {
		t.Fatal("underpaid")
	}
}
