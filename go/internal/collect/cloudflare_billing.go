package collect

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
)

// SHA-256 of the Sites account named by the independent Core Worker. A
// change needs a deliberate, reviewed change on both sides.
const SitesAccountSHA256 = "2f18c17de6c1546ef0f5ecc6035ca304f972ae64514fa01f59afb69fba776371"
const SitesBilling = "cloudflare-billing"

func digestSite(value string) string {
	d := sha256.Sum256([]byte(value))
	return hex.EncodeToString(d[:])
}

type sitesRecords struct {
	Cloudflare
	billing bool
	pin     string
}

func NewSitesRecords(account, token string, billing bool) Source {
	return &sitesRecords{Cloudflare: Cloudflare{Base: "https://api.cloudflare.com/client/v4", Account: account, Token: token}, billing: billing, pin: SitesAccountSHA256}
}
func (s *sitesRecords) Name() string {
	if s.billing {
		return SitesBilling
	}
	return s.Cloudflare.Name()
}
func (s *sitesRecords) Gaps() []string {
	if !s.billing {
		return s.Cloudflare.Gaps()
	}
	return []string{"Account billing history only. Delayed records, unsettled costs and unrecognized item types need independent review.", "Gross posted USD charges exclude credits. Billing history alone cannot identify the Manager."}
}

func (s *sitesRecords) Collect(cursor any) (*Record, error) {
	rec := &Record{Source: s.Name(), System: s.System()}
	if s.Token == "" || digestSite(s.Account) != s.pin || !endpoint(s.Base, "api.cloudflare.com", "/client/v4") {
		return rec, errors.New("Sites evidence needs the pinned account and a read credential")
	}
	var err error
	if s.billing {
		err = s.history(rec)
	} else {
		rec, err = s.Cloudflare.Collect(cursor)
	}
	// Do not copy the account or hosted invoice links into public metadata.
	for _, r := range rec.Responses {
		r.Evidence["endpoint"] = strings.ReplaceAll(entry.Str(r.Evidence["endpoint"]), s.Account, "{sites_account_id}")
	}
	if rec.Summary == nil {
		rec.Summary = map[string]any{}
	}
	rec.Summary["account_sha256"] = s.pin
	if err != nil {
		return rec, errors.New("incomplete Sites evidence")
	}
	return rec, nil
}

// Convert only amounts with an exact decimal-cent representation. Never
// round a sub-cent charge to fit the evidence model.
func usdCents(v any) (int, bool) {
	amount, ok := v.(float64)
	if !ok || amount < 0 || amount > 9e12 {
		return 0, false
	}
	whole, fraction, _ := strings.Cut(strconv.FormatFloat(amount, 'f', -1, 64), ".")
	if len(fraction) > 2 {
		return 0, false
	}
	n, err := strconv.Atoi(whole + (fraction + "00")[:2])
	return n, err == nil && n >= 0
}

// Read an entire bounded snapshot, including overlapping items on every
// collection. A cursor must not skip a late posting or status change.
func (s *sitesRecords) history(rec *Record) error {
	invalid := errors.New("incomplete billing history")
	items := []any{}
	seen := map[string]bool{}
	total := -1
	incomplete := 0
	for page := 1; page <= 20; page++ {
		rawURL := fmt.Sprintf("%s/accounts/%s/billing/history?page=%d&per_page=50", s.Base, s.Account, page)
		r, err := rec.fetch(s.HTTP, rawURL, http.Header{"Authorization": {"Bearer " + s.Token}})
		if err != nil {
			return invalid
		}
		body := object(r.data())
		rows, ok := body["result"].([]any)
		if !ok || body["success"] != true || len(rows) > 50 {
			return invalid
		}
		info := object(body["result_info"])
		if info != nil {
			if n, exists := info["page"]; exists && n != float64(page) {
				return invalid
			}
			if count, exists := info["total_count"]; exists {
				n, ok := entry.Int(count)
				if !ok || n > 1000 || total >= 0 && total != n {
					return invalid
				}
				total = n
			}
		}
		for _, value := range rows {
			row := object(value)
			id := entry.Str(row["id"])
			if id == "" || seen[id] {
				return invalid
			}
			seen[id] = true
			when, err := time.Parse(time.RFC3339, entry.Str(row["occurred_at"]))
			amount, ok := usdCents(row["amount"])
			kind := strings.ToLower(entry.Str(row["type"]))
			status := strings.ToLower(entry.Str(row["status"]))
			if err != nil || !ok || !strings.EqualFold(entry.Str(row["currency"]), "USD") ||
				(kind != "payment" && kind != "charge" && kind != "purchase") ||
				(status != "paid" && status != "succeeded" && status != "completed") {
				incomplete++
				continue
			}
			items = append(items, map[string]any{"billing_id_sha256": digestSite(id), "amount_cents": float64(amount), "occurred_at": when.UTC().Format(time.RFC3339Nano)})
		}
		if len(rows) < 50 || total == len(seen) {
			if total >= 0 && total != len(seen) {
				return invalid
			}
			if incomplete > 0 {
				rec.Issues = append(rec.Issues, "billing rows need independent classification")
			}
			rec.Summary = map[string]any{"posted": items, "unclassified": float64(incomplete), "currency": "USD"}
			return nil
		}
	}
	return invalid
}
