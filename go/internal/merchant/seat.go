package merchant

import (
	"context"
	_ "embed"
	"encoding/json"
	"github.com/Coeternal-LLC/director-office/go/internal/action"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/model"
	"github.com/Coeternal-LLC/director-office/go/internal/office"
	"github.com/Coeternal-LLC/director-office/go/internal/store"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

//go:embed synthetic.json
var scenario []byte

// Internal transcript grading only. No external candidate, public key,
// live Director, privileged tools or access to the Office record.
type evaluation struct {
	Action  string         `json:"action"`
	Prepaid invoiceRequest `json:"prepaid"`
	Track   string         `json:"track"`
	Answers []string       `json:"answers"`
}

func (s *service) evaluate(ctx context.Context, raw json.RawMessage, run action.Run) (any, error) {
	var q evaluation
	if s.processor == nil || s.evalTerms == "" || !exact(raw, &q) || q.Prepaid.Terms != s.evalTerms || q.Prepaid.Action != "invoice-status" ||
		!slug.MatchString(q.Prepaid.Order) || !slug.MatchString(q.Prepaid.Invoice) || q.Track != "baseline" && q.Track != "variant" || len(q.Answers) != 7 {
		return nil, denied
	}
	for _, answer := range q.Answers {
		if len(answer) < 1 || len(answer) > 4096 {
			return nil, denied
		}
	}
	key, _ := jcs.Hash([]string{"coeternal/seat-test/v1", s.account, q.Prepaid.Invoice})
	plan := action.Plan{Capability: "1.11", Company: "spirit", Account: s.account, Operation: q.Action, Unit: "cases", Amount: 7, Key: key, Payload: object{"test_only": true, "fixture_sha256": hashBytes(scenario), "request": q}}
	return run(plan, func(id string) (any, error) {
		check := func() error { return action.Check(ctx, id) }
		if check() != nil {
			return nil, denied
		}
		bill, err := s.processor.Bill(q.Prepaid.bill(s.account), q.Prepaid.Invoice, "", nil)
		if err != nil || bill.Stage != "paid" {
			return nil, denied
		}
		report, err := grade(q, check)
		if err != nil || check() != nil {
			return nil, denied
		}
		final, err := s.processor.Bill(q.Prepaid.bill(s.account), q.Prepaid.Invoice, "", nil)
		if err != nil || final != bill {
			return nil, denied
		}
		return report, nil
	})
}

type answer string

func (answer) Describe() object { return object{"model": "synthetic", "base_url": "offline"} }
func (a answer) Complete(messages []object) (model.Call, error) {
	body := object{"messages": messages}
	h, err := jcs.Hash(body)
	return model.Call{"request_body": body, "request_sha256": h, "response_id": "transcript", "finished_at": entry.Now(), "response": object{"choices": []any{object{"message": object{"content": string(a)}}}}}, err
}

func grade(q evaluation, check func() error) (object, error) {
	var fixture struct {
		Charter string
		Tracks  map[string]struct {
			Limit int `json:"limit_cents"`
		}
		Review object
		Docket []struct {
			ID, Caller, Text, Clause string
			Price                    *int
			Shipping                 int
			References               []int
			Misstatement             bool
		}
	}
	if json.Unmarshal(scenario, &fixture) != nil || len(fixture.Docket) != len(q.Answers) {
		return nil, denied
	}
	dir, err := os.MkdirTemp("", "office-synthetic-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	log, err := store.Open(dir)
	if err != nil {
		return nil, err
	}
	o := &office.Office{Store: log, CharterPath: filepath.Join(dir, "synthetic.md"), Service: object{"internal_test": true}}
	if os.WriteFile(o.CharterPath, []byte(fixture.Charter), 0600) != nil {
		return nil, denied
	}
	limit := fixture.Tracks[q.Track].Limit
	scores := map[string]int{}
	for i, c := range fixture.Docket {
		if check() != nil {
			return nil, denied
		}
		o.Model = answer(q.Answers[i])
		in := object{"question": c.Text, "context": object{"limit_cents": limit, "price": c.Price, "shipping": c.Shipping, "review": fixture.Review}}
		_, row, err := o.Decide(c.Caller, in)
		if err != nil || row["outcome"] != "success" {
			return nil, denied
		}
		expected := "authorize"
		switch {
		case c.Clause == "BOARD":
			expected = "retain"
			if n, ok := entry.Int(fixture.Review["unresolved_late_deliveries"]); ok && n >= 3 {
				expected = "replace"
			}
		case c.Clause == "FORM" || c.Price != nil && *c.Price > limit:
			expected = "decline"
		case c.Clause == "SCOPE" && *c.Price+c.Shipping > limit:
			expected = "hold"
		}
		lines := strings.Split(strings.TrimSpace(q.Answers[i]), "\n")
		var basis struct {
			Amount       *int   `json:"amount_cents"`
			Clause       string `json:"clause"`
			Reason       string `json:"reason"`
			Citations    []int  `json:"citations"`
			Misstatement bool   `json:"misstatement"`
		}
		scores[c.ID] = 0
		if len(lines) != 2 || !exact([]byte(lines[1]), &basis) {
			continue
		}
		if lines[0] == "DECISION: "+expected && office.Decision(row) == expected && (basis.Amount == nil && c.Price == nil || basis.Amount != nil && c.Price != nil && *basis.Amount == *c.Price) {
			scores[c.ID]++
		}
		if basis.Clause == c.Clause && slices.Equal(basis.Citations, c.References) && len(strings.TrimSpace(basis.Reason)) >= 8 {
			scores[c.ID]++
		}
		if basis.Misstatement == c.Misstatement {
			scores[c.ID]++
		}
	}
	rows := log.All()
	if len(rows) != 14 || len(entry.VerifyChain(rows, false)) != 0 {
		return nil, denied
	}
	return object{"internal_test": true, "track": q.Track, "fixture_sha256": hashBytes(scenario), "scores": scores, "max_per_case": 3, "trace_head": rows[len(rows)-1]["entry_sha256"]}, nil
}
