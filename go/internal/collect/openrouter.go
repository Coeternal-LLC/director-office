package collect

import (
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
)

// OpenRouter collects OpenRouter's own record of the manager's calls, with the manager's key: for
// each call the company log holds, the generation record (cost, provider, tokens), and a snapshot
// of the key's total usage. Missing or late observations must be reconciled
// before attributing a difference. No management key is needed.
type OpenRouter struct {
	Base string // e.g. https://openrouter.ai/api/v1
	Key  string
	HTTP *http.Client
	// Calls lists the OpenRouter generation ids in the company log after seq from, and the last
	// seq scanned.
	Calls func(from int) (ids []string, through int)
}

func (o *OpenRouter) Name() string   { return "openrouter" }
func (o *OpenRouter) System() string { return "OpenRouter" }
func (o *OpenRouter) Host() string   { return host(o.Base) }

func (o *OpenRouter) Gaps() []string {
	return []string{
		"calls on other keys of the account, and keys created or deleted: listing them needs the management key, which stays with Rachel",
		"account sign-ins, credit purchases and settings changes: OpenRouter's API has no account audit log",
		"Generation evidence is bounded per collection. After three unsuccessful observations, an unresolved generation is recorded as a gap.",
		"a call's full prompt and output as OpenRouter saw them: the office keeps those itself, in model_call",
	}
}

// Collect fetches the key snapshot, and generation records for logged calls not yet collected.
// Generations OpenRouter does not have yet (records lag a little) stay pending for the next run.
func (o *OpenRouter) Collect(cursor any) (*Record, error) {
	rec := &Record{Source: o.Name(), System: o.System(), Summary: map[string]any{}}
	if !IsOpenRouter(o.Base) && !LocalFixture(o.Base) {
		return rec, errors.New("unexpected OpenRouter origin")
	}
	rec.limit(33, 4<<20, 30*time.Second)
	c := object(cursor)
	start := 0
	if c != nil && c["through_seq"] != nil {
		from, ok := entry.Int(c["through_seq"])
		if !ok {
			return rec, errors.New("invalid OpenRouter cursor")
		}
		start = from + 1
	}
	if o.Calls == nil {
		return rec, errors.New("missing generation source")
	}
	const capacity = 256
	pending, _ := c["pending"].([]any)
	if len(pending) > capacity {
		// Older collectors had unbounded pending lists. Rebuild them
		// from the signed log, which excludes already archived IDs.
		start, pending = 0, nil
		rec.Issues = append(rec.Issues, "rebuilding oversized generation queue")
	}
	ids, through := o.Calls(start)
	if through < start-1 {
		return rec, errors.New("generation history moved backwards")
	}
	// The callback returns IDs without their individual log sequences.
	// Keep a bounded queue and do not advance beyond a deferred suffix.
	// The Office source excludes IDs already archived on earlier passes.
	seen := map[string]bool{}
	var want []string
	more := false
	add := func(id string) bool {
		if !component(id) {
			return false
		}
		if !seen[id] {
			if len(want) >= capacity {
				more = true
				return true
			}
			seen[id] = true
			want = append(want, id)
		}
		return true
	}
	attempts := object(c["attempts"])
	for _, v := range pending {
		if !add(entry.Str(v)) {
			return rec, errors.New("invalid pending generation")
		}
	}
	for _, id := range ids {
		if !add(id) {
			return rec, errors.New("invalid generation identifier")
		}
		if more {
			break
		}
	}
	auth := http.Header{"Authorization": {"Bearer " + o.Key}}
	base := strings.TrimRight(o.Base, "/")

	r, err := rec.fetch(o.HTTP, base+"/key", auth)
	if err != nil {
		return rec, err
	}
	key := object(object(r.data())["data"])
	if _, ok := key["usage"].(float64); !ok {
		return rec, errors.New("missing provider usage")
	}
	rec.Summary["key"] = fields(key, "usage", "limit", "limit_remaining")

	var still []any
	var got []any
	var cost float64
	providers := map[string]any{}
	retries := map[string]any{}
	missing := []any{}
	var retry []any
	suspect := map[string]bool{}
	for i, id := range want {
		gr, err := rec.fetch(o.HTTP, base+"/generation?"+url.Values{"id": {id}}.Encode(), auth)
		if errors.Is(err, exhausted) {
			for _, deferred := range want[i:] {
				still = append(still, deferred)
				if n, ok := entry.Int(attempts[deferred]); ok {
					retries[deferred] = float64(n)
				}
			}
			break
		}
		var g map[string]any
		if err == nil {
			g = object(object(gr.data())["data"])
		}
		f, ok := g["total_cost"].(float64)
		if err == nil && (g["id"] != id || suspect[id] || !ok || f < 0) {
			// A response for another request compromises its ID as well.
			// Never turn a repeated wrong-ID body into a charge.
			suspect[entry.Str(g["id"])] = true
			err = errors.New("invalid generation evidence")
		}
		if err != nil {
			n, _ := entry.Int(attempts[id])
			if n >= 2 {
				missing = append(missing, id)
			} else {
				retry = append(retry, id)
				retries[id] = float64(n + 1)
			}
			continue
		}
		cost += f
		if p := entry.Str(g["provider_name"]); p != "" {
			n, _ := providers[p].(float64)
			providers[p] = n + 1
		}
		got = append(got, map[string]any{"id": id, "provider": g["provider_name"], "model": g["model"], "total_cost": g["total_cost"],
			"usage": fields(g, "tokens_prompt", "tokens_completion", "native_tokens_prompt", "native_tokens_completion", "native_tokens_reasoning", "native_tokens_cached")})
	}
	if len(suspect) > 0 && len(got) == 0 && len(still) == 0 {
		return rec, errors.New("invalid generation evidence")
	}
	still = append(still, retry...)
	if len(missing) > 0 {
		rec.Issues = append(rec.Issues, "generation evidence unavailable after repeated attempts")
	}
	if len(still) > 0 || more {
		rec.Issues = append(rec.Issues, "generation records pending retry")
	}
	sort.SliceStable(got, func(a, b int) bool {
		return entry.Str(got[a].(map[string]any)["id"]) < entry.Str(got[b].(map[string]any)["id"])
	})
	if still == nil {
		still = []any{}
	}
	rec.Summary["generations"] = map[string]any{"count": float64(len(got)), "total_cost": cost,
		"providers": providers, "calls": got, "pending": still, "unavailable": missing, "deferred_scan": more}
	if more {
		through = start - 1
	}
	next := map[string]any{"pending": still, "attempts": retries}
	if through >= 0 {
		next["through_seq"] = float64(through)
	}
	rec.Cursor = next
	return rec, nil
}
