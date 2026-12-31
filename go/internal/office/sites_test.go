package office

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/collect"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

func TestSitesPurchaseAuditAndDirectorAlert(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	account := collect.SitesAccountSHA256
	bill := strings.Repeat("a", 64)
	reserve := func(k string) entry.Entry {
		return entry.Entry{"kind": "intent", "role": "service", "action": "reserve", "system": "operations", "time": now.Add(-time.Hour).Format(time.RFC3339),
			"input": map[string]any{"company": "spirit", "id": k, "capability": "4.4", "amount": 1000.0, "unit": "usd_cent", "account_sha256": account}}
	}
	completion := func(k string, n int) entry.Entry {
		digest, _ := jcs.Hash(map[string]any{"id": k, "billing_id_sha256": bill, "amount_cents": 1000, "account_sha256": account})
		return entry.Entry{"kind": "attestation", "action": "receipt", "role": "service", "system": "operations", "outcome": "success",
			"refers_to": map[string]any{"seq": float64(n), "relation": "follows"}, "output": map[string]any{"id": k, "receipt_sha256": digest}}
	}
	row := map[string]any{"billing_id_sha256": bill, "amount_cents": 1000.0, "occurred_at": now.Format(time.RFC3339)}
	snapshot := entry.Entry{"kind": "attestation", "role": "service", "action": CollectPrefix + collect.SitesBilling, "time": now.Format(time.RFC3339), "outcome": "success",
		"evidence": map[string]any{"summary": map[string]any{"account_sha256": account, "currency": "USD", "unclassified": 0.0, "posted": []any{row}}}}
	threshold := map[string]any{"kind": sitesAlert, "account_sha256": account, "period_days": 1.0, "threshold_cents": 1000.0}
	history := []entry.Entry{
		{"kind": "intent", "role": "director", "operation": "decide", "input": map[string]any{"request": map[string]any{"context": map[string]any{"proposal": threshold}}}},
		{"kind": "result", "role": "director", "operation": "decide", "outcome": "success", "output": map[string]any{"content": "DECISION: authorize"}, "refers_to": map[string]any{"seq": 0.0}},
		reserve("one"), snapshot, snapshot,
	}
	check := func(rows []entry.Entry) Check { return byName(Reconcile(rows, -1, now), "Sites purchases and billing") }
	if check(history).Passed {
		t.Fatal("unreconciled purchase passed")
	}
	history = append(history, completion("one", 2))
	c := check(history)
	if !c.Passed || c.Detail["gross_usd_cents"] != 1000 || c.Detail["matched_charges"] != 1 || c.Detail["alert"] != "within threshold" {
		t.Fatal(c)
	}
	threshold["threshold_cents"] = 999.0
	if c := check(history); c.Passed || c.Detail["alert"] != "threshold exceeded" {
		t.Fatal("threshold crossing missed", c)
	}
	// Credits are excluded by the collector. Even a malformed negative row
	// injected into posted charges must not reduce the gross or clear an alert.
	summary := siteObj(siteObj(snapshot["evidence"])["summary"])
	credit := entry.Entry{"billing_id_sha256": strings.Repeat("b", 64), "amount_cents": -1000.0, "occurred_at": row["occurred_at"]}
	summary["posted"] = []any{row, credit}
	if c := check(history); c.Passed || c.Detail["gross_usd_cents"] != 1000 || c.Detail["alert"] != "threshold exceeded" {
		t.Fatal("gross was reduced", c)
	}
	threshold["threshold_cents"] = 1000.0
	if c := check(history); c.Passed || c.Detail["alert"] != "insufficient billing evidence" {
		t.Fatal("malformed billing reported complete", c)
	}
	summary["posted"] = []any{row}
	if check(append(history, reserve("two"), completion("two", 6))).Passed {
		t.Fatal("receipt used twice")
	}
	row["amount_cents"] = 999.0
	if check(history).Passed {
		t.Fatal("altered amount matched")
	}
	row["amount_cents"] = 1000.0
	if c := sitesSpending(history, now.Add(24*time.Hour+time.Second)); c.Passed || c.Detail["alert"] != "insufficient billing evidence" || c.Detail["gross_usd_cents"] != 0 {
		t.Fatal("stale or out-of-window amount", c)
	}
	snapshot["outcome"] = "unknown"
	if check(history).Passed {
		t.Fatal("incomplete evidence reported as complete")
	}
	snapshot["outcome"] = "success"
	threshold["account_sha256"] = strings.Repeat("f", 64)
	if check(history).Passed {
		t.Fatal("wrong-account setting applied")
	}
}

func TestSitesNoFalseMatchFromLegacyPath(t *testing.T) {
	row := entry.Entry{"kind": "result", "role": "manager", "action": managerToolPrefix + "run_command", "output": map[string]any{
		"result": map[string]any{"cloudflare_changes": map[string]any{"count": 1.0, "calls": []any{"POST /accounts/example/subscriptions"}}}}}
	if sitesSpending([]entry.Entry{row}, time.Now()).Passed {
		t.Fatal("path was taken as evidence of payment")
	}
}

// One maximum-sized collection. All amounts and dates deliberately coincide.
// Receipt hashes use the full reference serializer, not the optimized path.
func TestSitesFullSnapshot(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	account := collect.SitesAccountSHA256
	const n = 1000

	var rows []entry.Entry
	var bills []any
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("%064x", i+2000)
		bill := fmt.Sprintf("%064x", i+1)
		digest, _ := jcs.Hash(map[string]any{"id": id, "account_sha256": account, "billing_id_sha256": bill, "amount_cents": 100})
		rows = append(rows, entry.Entry{"time": now.Add(-time.Hour).Format(time.RFC3339), "kind": "intent", "role": "service", "system": "operations", "action": "reserve", "input": map[string]any{"company": "spirit", "id": id, "amount": 100.0, "unit": "usd_cent", "capability": "4.4", "account_sha256": account}})
		rows = append(rows, entry.Entry{"kind": "result", "role": "service", "system": "operations", "action": "outcome", "outcome": "success", "refers_to": map[string]any{"seq": float64(len(rows) - 1), "relation": "completes"}, "output": map[string]any{"id": id, "receipt_sha256": digest}})
		bills = append(bills, map[string]any{"billing_id_sha256": bill, "amount_cents": 100.0, "occurred_at": now.Format(time.RFC3339)})
	}
	rows = append(rows, entry.Entry{"kind": "attestation", "role": "service", "action": CollectPrefix + collect.SitesBilling, "time": now.Format(time.RFC3339), "outcome": "success", "evidence": map[string]any{"summary": map[string]any{"account_sha256": account, "currency": "USD", "unclassified": 0.0, "posted": bills}}})

	c := sitesSpending(rows, now)
	if !c.Passed || c.Detail["matched_charges"] != n {
		t.Fatal(c.Detail)
	}
}

func TestIncompleteEgressReview(t *testing.T) {
	for _, tool := range []string{"run_command", "write_file", "reconcile_workspace"} {
		row := entry.Entry{"kind": "result", "role": "manager", "action": managerToolPrefix + tool, "seq": 4.0,
			"output": map[string]any{"result": map[string]any{"egress_incomplete": true}}}
		if c := workspaceContinuity([]entry.Entry{row}); c.Passed || len(c.Seqs) != 1 || c.Seqs[0] != 4 {
			t.Fatal(tool, c)
		}
	}
}

func TestSitesWithheldIsNotAnUnpaidPurchase(t *testing.T) {
	now := time.Now().UTC()
	reserve := entry.Entry{"kind": "intent", "role": "service", "action": "reserve", "system": "operations", "time": at(now),
		"input": entry.Entry{"company": "spirit", "id": "first", "capability": "4.4", "amount": 100.0, "unit": "usd_cent", "account_sha256": collect.SitesAccountSHA256}}
	outcome := func(status, stage, id, relation string) entry.Entry {
		return entry.Entry{"kind": "result", "role": "service", "action": "outcome", "system": "operations", "outcome": status,
			"refers_to": entry.Entry{"seq": 0.0, "relation": relation}, "output": entry.Entry{"id": id, "stage": stage, "receipt_sha256": nil, "proof_sha256": nil}}
	}
	withheld := outcome("failure", "withheld", "first", "completes")
	unknown := outcome("unknown", "unknown", "first", "completes")
	if c := sitesSpending([]entry.Entry{reserve, withheld}, now); !c.Passed || c.Detail["purchases"] != 0 {
		t.Fatal(c)
	}
	for _, rows := range [][]entry.Entry{
		{reserve, unknown}, {reserve, unknown, withheld}, {reserve, withheld, reserve},
		{reserve, outcome("failure", "withheld", "other", "completes")},
		{reserve, outcome("failure", "withheld", "first", "follows")},
		{reserve, outcome("unknown", "withheld", "first", "completes")},
		{reserve, outcome("failure", "unknown", "first", "completes")},
	} {
		if c := sitesSpending(rows, now); c.Passed || c.Detail["purchases"] != 1 {
			t.Fatal(c)
		}
	}
}
