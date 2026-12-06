package collect

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/internal/entry"
)

// Increase collects the bank account's event feed and transactions (sandbox for now).
type Increase struct {
	Base string // e.g. https://sandbox.increase.com
	Key  string
	HTTP *http.Client
	// Start is how far back the first run reaches, with no cursor yet.
	Start time.Duration
}

func (i *Increase) Name() string   { return "increase" }
func (i *Increase) System() string { return "Increase sandbox" }
func (i *Increase) Host() string   { u, _ := url.Parse(i.Base); return u.Host }

func (i *Increase) Gaps() []string {
	return []string{
		"dashboard sign-ins and who used the dashboard: Increase's API has no user audit log",
		"API keys created, rotated or revoked, and changes to account users and their permissions",
		"anything Increase does not turn into an event (events cover objects created or updated through the API or dashboard)",
	}
}

// Collect lists events and transactions created after the cursor's times, oldest first, paging
// until none are left (at most 20 pages of 100 each per run; the rest comes next run).
func (i *Increase) Collect(cursor any) (*Record, error) {
	c, _ := cursor.(map[string]any)
	since := time.Now().Add(-i.Start).UTC().Format(time.RFC3339)
	if i.Start == 0 {
		since = time.Now().Add(-7 * 24 * time.Hour).UTC().Format(time.RFC3339)
	}
	rec := &Record{Source: i.Name(), System: i.System(), Summary: map[string]any{}}
	next := map[string]any{}
	for _, kind := range []string{"events", "transactions"} {
		after := entry.Str(c[kind+"_after"])
		if after == "" {
			after = since
		}
		items, resps, err := i.list(kind, after)
		rec.Responses = append(rec.Responses, resps...)
		if err != nil {
			return rec, err
		}
		next[kind+"_after"] = after
		if len(items) > 0 {
			next[kind+"_after"] = entry.Str(items[len(items)-1]["created_at"])
		}
		rec.Summary[kind] = summarize(kind, items)
	}
	rec.Cursor = next
	return rec, nil
}

func (i *Increase) list(kind, after string) ([]map[string]any, []*Response, error) {
	var items []map[string]any
	var resps []*Response
	seen := map[string]bool{}
	cursor := ""
	for page := 0; page < 20; page++ {
		q := url.Values{"limit": {"100"}, "created_at.after": {after}}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		r, err := Get(i.HTTP, strings.TrimRight(i.Base, "/")+"/"+kind+"?"+q.Encode(),
			http.Header{"Authorization": {"Bearer " + i.Key}})
		if err != nil {
			return items, resps, fmt.Errorf("%s: %w", kind, err)
		}
		resps = append(resps, r)
		if !CertainOK(r) {
			return items, resps, Errorf(r)
		}
		var out struct {
			Data       []map[string]any `json:"data"`
			NextCursor *string          `json:"next_cursor"`
		}
		if err := json.Unmarshal(r.Body, &out); err != nil {
			return items, resps, fmt.Errorf("%s: %w", kind, err)
		}
		for _, d := range out.Data {
			if id := entry.Str(d["id"]); id != "" && !seen[id] && entry.Str(d["created_at"]) > after {
				seen[id] = true
				items = append(items, d)
			}
		}
		if out.NextCursor == nil || *out.NextCursor == "" {
			break
		}
		cursor = *out.NextCursor
	}
	sort.SliceStable(items, func(a, b int) bool {
		return entry.Str(items[a]["created_at"]) < entry.Str(items[b]["created_at"])
	})
	return items, resps, nil
}

// summarize says what was collected without naming anyone: counts, categories, the time range,
// object ids, and for transactions the totals in and out.
func summarize(kind string, items []map[string]any) map[string]any {
	s := map[string]any{"count": float64(len(items))}
	if len(items) == 0 {
		return s
	}
	var ids []any
	cats := map[string]any{}
	var in, out float64
	for _, it := range items {
		ids = append(ids, it["id"])
		cat := entry.Str(it["category"])
		if src, ok := it["source"].(map[string]any); ok && cat == "" {
			cat = entry.Str(src["category"])
		}
		if cat != "" {
			n, _ := cats[cat].(float64)
			cats[cat] = n + 1
		}
		if a, ok := it["amount"].(float64); ok {
			if a >= 0 {
				in += a
			} else {
				out -= a
			}
		}
	}
	s["ids"], s["categories"] = ids, cats
	s["first_created_at"], s["last_created_at"] = items[0]["created_at"], items[len(items)-1]["created_at"]
	if kind == "transactions" {
		s["total_in_cents"], s["total_out_cents"] = in, out
	}
	return s
}
