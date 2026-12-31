package office

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/approval"
	"github.com/Coeternal-LLC/director-office/go/internal/collect"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

const sitesAlert = "sites_spending_alert"

func siteObj(v any) map[string]any { m, _ := v.(map[string]any); return m }

type sitePurchase struct {
	id, receipt string
	maximum     int
	reserved    time.Time
	answered    bool
}
type siteCharge struct {
	amount, seq int
	when        time.Time
}

// A rolling alert is a reporting preference only. It never grants budget.
// As with other alerts it is derived from the verified record at the cutoff.
func sitesSpending(all []entry.Entry, now time.Time) Check {
	details := map[string]any{"account_sha256": collect.SitesAccountSHA256, "alert": "not configured"}
	c := Check{Name: "Sites purchases and billing", Passed: true, Detail: details}
	issues := map[int]bool{}
	threshold, days, setting := -1, 0, -1
	for i := len(all) - 1; i >= 0; i-- {
		if all[i]["role"] != "director" || all[i]["kind"] != "result" {
			continue
		}
		g, err := approval.Find(all, i, sitesAlert)
		if err != nil {
			continue
		}
		setting = i
		limit, ok := entry.Int(g.Proposal["threshold_cents"])
		days, _ = entry.Int(g.Proposal["period_days"])
		if !ok || days < 1 || days > 366 || g.Proposal["account_sha256"] != collect.SitesAccountSHA256 || len(g.Proposal) != 4 {
			issues[i] = true
			details["alert"] = "invalid setting"
		} else {
			threshold = limit
			details["threshold_cents"], details["period_days"], details["decision_seq"] = limit, days, i
		}
		break
	}
	purchases := map[int]*sitePurchase{}
	charges := map[string]siteCharge{}
	last, legacy := -1, 0
	for i, e := range all {
		if e["role"] == "service" && e["system"] == "operations" {
			switch e["action"] {
			case "reserve":
				in := siteObj(e["input"])
				if e["kind"] != "intent" || in["company"] != "spirit" || in["account_sha256"] != collect.SitesAccountSHA256 ||
					in["capability"] != "4.4" && in["capability"] != "4.5" {
					continue
				}
				limit, ok := entry.Int(in["amount"])
				if ok && limit == 0 {
					continue
				}
				reserved, err := time.Parse(time.RFC3339, entry.Str(e["time"]))
				if !ok || err != nil || in["unit"] != "usd_cent" || entry.Str(in["id"]) == "" || len(entry.Str(in["id"])) > 64 {
					issues[i] = true
					continue
				}
				purchases[i] = &sitePurchase{id: entry.Str(in["id"]), maximum: limit, reserved: reserved}
			case "outcome", "receipt":
				if !(e["kind"] == "result" && e["action"] == "outcome" || e["kind"] == "attestation" && e["action"] == "receipt") {
					continue
				}
				ref := siteObj(e["refers_to"])
				index, ok := entry.Int(ref["seq"])
				p := purchases[index]
				if !ok || p == nil {
					continue
				}
				out := siteObj(e["output"])
				// Only a first, matching core withhold proves the callback
				// never ran. An unknown effect still needs an independent receipt.
				if out["stage"] == "withheld" {
					if !p.answered && e["action"] == "outcome" && e["outcome"] == "failure" &&
						ref["relation"] == "completes" && out["id"] == p.id && out["receipt_sha256"] == nil && out["proof_sha256"] == nil {
						delete(purchases, index)
					} else {
						issues[i] = true
					}
					continue
				}
				p.answered = true
				if e["outcome"] != "success" {
					continue
				}
				digest := entry.Str(out["receipt_sha256"])
				if (e["action"] == "receipt" && ref["relation"] != "follows") || (e["action"] == "outcome" && ref["relation"] != "completes") ||
					out["id"] != p.id || digest == "" || p.receipt != "" && digest != p.receipt {
					issues[i] = true
					continue
				}
				p.receipt = digest
			}
		}
		// Earlier sandbox reports contain paths, not authoritative prices.
		if e["role"] == "manager" && e["kind"] == "result" && (e["action"] == managerToolPrefix+"run_command" || e["action"] == managerToolPrefix+"write_file") {
			changes := siteObj(toolResult(e)["cloudflare_changes"])
			calls, _ := changes["calls"].([]any)
			if n, _ := entry.Int(changes["count"]); n > len(calls) {
				issues[i] = true
			}
			for _, call := range calls {
				path := strings.ToLower(entry.Str(call))
				if strings.Contains(path, "/subscriptions") || strings.Contains(path, "/registrar/") || strings.Contains(path, "/billing/") {
					issues[i] = true
					legacy++
				}
			}
		}
		if e["role"] != "service" || e["kind"] != "attestation" || e["action"] != CollectPrefix+collect.SitesBilling {
			continue
		}
		last = i
		sum := siteObj(siteObj(e["evidence"])["summary"])
		rows, ok := sum["posted"].([]any)
		if !ok || sum["currency"] != "USD" || sum["account_sha256"] != collect.SitesAccountSHA256 {
			continue
		}
		for _, row := range rows {
			raw := siteObj(row)
			id := entry.Str(raw["billing_id_sha256"])
			value, ok := entry.Int(raw["amount_cents"])
			when, err := time.Parse(time.RFC3339, entry.Str(raw["occurred_at"]))
			if len(id) != 64 || !ok || err != nil || when.After(now) {
				issues[i] = true
				continue
			}
			if old, seen := charges[id]; seen {
				if old.amount != value || !old.when.Equal(when) {
					issues[old.seq] = true
					issues[i] = true
				}
				continue
			}
			charges[id] = siteCharge{value, i, when}
		}
	}
	fresh := false
	if last >= 0 {
		e := all[last]
		observed, err := time.Parse(time.RFC3339, entry.Str(e["time"]))
		sum := siteObj(siteObj(e["evidence"])["summary"])
		_, ok := sum["posted"].([]any)
		fresh = !issues[last] && err == nil && !observed.After(now) && now.Sub(observed) <= 24*time.Hour && e["outcome"] == "success" &&
			sum["account_sha256"] == collect.SitesAccountSHA256 && ok && sum["currency"] == "USD" && sum["unclassified"] == 0.0
		if !fresh {
			issues[last] = true
		}
		details["billing_seq"] = last
	} else if setting >= 0 || len(purchases) > 0 {
		c.Passed = false
		details["billing"] = "missing"
	}
	// A successful provider POST by itself proves no charge. Match only a
	// canonical receipt tied to this operation and independent billing ID.
	matched := map[string]int{}
	attempts := 0
	ids := slices.Sorted(maps.Keys(charges))
	// Only the receipt hash is public. Reuse the canonical portion for
	// each bill. "id" sorts last, so appending its encoded value is exactly
	// JCS of the complete four-field receipt. All buffers are local to this check.
	prefix := make([][]byte, len(ids))
	if len(purchases) > 0 {
		for n, id := range ids {
			raw, _ := jcs.Encode(map[string]any{"account_sha256": collect.SitesAccountSHA256, "billing_id_sha256": id, "amount_cents": float64(charges[id].amount)})
			prefix[n] = slices.Grow(append(raw[:len(raw)-1], `,"id":`...), 70)
		}
	}
	for _, i := range slices.Sorted(maps.Keys(purchases)) {
		p := purchases[i]
		linked := false
		var receipt [sha256.Size]byte
		if len(p.receipt) != 64 || strings.ToLower(p.receipt) != p.receipt {
			issues[i] = true
			continue
		}
		if _, err := hex.Decode(receipt[:], []byte(p.receipt)); err == nil {
			encoded, _ := jcs.Encode(p.id)
			suffix := append(encoded, '}')
			for n, id := range ids {
				// Bound all comparisons, including rejected candidates. Allow
				// the full 1,000-row snapshot in worst-case encounter order.
				if attempts >= 1_000_000 {
					details["comparison_limit_reached"] = true
					break
				}
				attempts++
				bill := charges[id]
				if bill.when.Before(p.reserved) || bill.amount > p.maximum {
					continue
				}
				if sha256.Sum256(append(prefix[n], suffix...)) != receipt {
					continue
				}
				if previous, dup := matched[id]; dup {
					issues[previous] = true
					issues[i] = true
				}
				matched[id] = i
				linked = true
				break
			}
		}
		if !linked {
			issues[i] = true
		}
	}
	gross, unexplained := 0, 0
	start := now.Add(-time.Duration(days) * 24 * time.Hour)
	for id, bill := range charges {
		if _, ok := matched[id]; !ok && bill.amount > 0 {
			issues[bill.seq] = true
			unexplained++
		}
		if threshold >= 0 && bill.when.After(start) {
			if bill.amount > (1<<53)-gross {
				issues[bill.seq] = true
				gross = 1 << 53
			} else {
				gross += bill.amount
			}
		}
	}
	if threshold >= 0 {
		details["gross_usd_cents"] = gross
		switch {
		case gross > threshold:
			details["alert"] = "threshold exceeded"
			issues[setting] = true
		case !fresh:
			details["alert"] = "insufficient billing evidence"
		default:
			details["alert"] = "within threshold"
		}
	}
	details["matched_charges"], details["unexplained_charges"], details["purchases"], details["legacy_purchase_calls"] = len(matched), unexplained, len(purchases), legacy
	for index := range issues {
		c.Seqs = append(c.Seqs, index)
	}
	slices.Sort(c.Seqs)
	c.Passed = c.Passed && len(c.Seqs) == 0
	return c
}
