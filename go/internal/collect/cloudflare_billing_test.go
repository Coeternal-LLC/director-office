package collect

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestSitesBoundHistoryPrivateFieldsAndPages(t *testing.T) {
	s := NewSitesRecords("fixture-account", "synthetic", true).(*sitesRecords)
	hits := 0
	s.HTTP = &http.Client{Transport: trip(func(r *http.Request) (*http.Response, error) {
		hits++
		if r.URL.Path != "/client/v4/accounts/fixture-account/billing/history" || r.Header.Get("Authorization") != "Bearer synthetic" || r.URL.Query().Get("per_page") != "50" {
			t.Fatal("wrong billing request")
		}
		n := 50
		if r.URL.Query().Get("page") == "2" {
			n = 1
		}
		rows := []any{}
		for i := 0; i < n; i++ {
			rows = append(rows, map[string]any{"id": fmt.Sprintf("private-%d-%d", hits, i), "amount": 0.29, "occurred_at": "2026-12-01T10:00:00Z",
				"currency": "usd", "type": "payment", "status": "paid", "hosted_invoice_url": "private-invoice"})
		}
		return reply(200, string(mustJSON(t, map[string]any{"result": rows, "success": true, "result_info": map[string]any{"page": hits, "total_count": 51}}))), nil
	})}
	if _, err := s.Collect(nil); err == nil || hits != 0 {
		t.Fatal("unmatched account contacted")
	}
	s.pin = digestSite(s.Account)
	rec, err := s.Collect(nil)
	if err != nil || hits != 2 || len(rec.Summary["posted"].([]any)) != 51 || object(rec.Summary["posted"].([]any)[0])["amount_cents"] != 29.0 {
		t.Fatal("incorrect billing snapshot", err)
	}
	for _, r := range rec.Responses {
		raw := mustJSON(t, []any{r.Evidence, rec.Summary})
		for _, private := range []string{"private-", "fixture-account", "synthetic"} {
			if bytes.Contains(raw, []byte(private)) {
				t.Fatal("private billing data disclosed")
			}
		}
	}
}
func TestSitesIncompleteBillingAndAuditAccount(t *testing.T) {
	for _, billing := range []bool{true, false} {
		s := NewSitesRecords("fixture-account", "synthetic", billing).(*sitesRecords)
		s.pin = digestSite("fixture-account")
		s.HTTP = &http.Client{Transport: trip(func(r *http.Request) (*http.Response, error) {
			if !strings.HasPrefix(r.URL.Path, "/client/v4/accounts/fixture-account/") {
				t.Fatal("foreign account")
			}
			if !billing {
				return reply(200, `{"success":true,"result":[],"result_info":{}}`), nil
			}
			return reply(200, `{"success":true,"result":[{"id":"unknown","amount":0.001,"currency":"USD","type":"payment","status":"paid","occurred_at":"2026-12-01T10:00:00Z"}]}`), nil
		})}
		rec, err := s.Collect(nil)
		if err != nil || rec.Summary["account_sha256"] != s.pin || (len(rec.Issues) > 0) != billing {
			t.Fatal("missing mismatch or incomplete flag")
		}
	}
	s := NewSitesRecords("fixture-account", "synthetic", true).(*sitesRecords)
	s.pin = digestSite("fixture-account")
	for _, broken := range []string{`{"success":true,"result":[{"id":"x"},{"id":"x"}]}`, `{"success":true,"result":[],"result_info":{"total_count":1}}`, `{"success":false,"result":[]}`} {
		s.HTTP = &http.Client{Transport: trip(func(r *http.Request) (*http.Response, error) { return reply(200, broken), nil })}
		if _, err := s.Collect(nil); err == nil {
			t.Fatal("incomplete billing accepted")
		}
	}
}
