package collect

import (
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
)

// OpenRouter collects OpenRouter's own record of the manager's calls, with the manager's key: for
// each call the company log holds, the generation record (cost, provider, tokens), and a snapshot
// of the key's total usage. If the key's usage ever exceeds what the logged calls cost, someone
// else used the key. No management key is needed.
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
	c, _ := cursor.(map[string]any)
	from, _ := entry.Int(c["through_seq"])
	var pending []string
	if p, ok := c["pending"].([]any); ok {
		for _, x := range p {
			pending = append(pending, entry.Str(x))
		}
	}
	start := 0
	if c != nil {
		start = from + 1
	}
	ids, through := o.Calls(start)
	want := append(pending, ids...)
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
	seen := map[string]bool{}
	for _, id := range want {
		if seen[id] {
			continue
		}
		seen[id] = true
		if !component(id) {
			return rec, errors.New("invalid generation identifier")
		}
		gr, err := rec.fetch(o.HTTP, base+"/generation?"+url.Values{"id": {id}}.Encode(), auth)
		if err != nil {
			if gr != nil && gr.Evidence["http_status"] == float64(http.StatusNotFound) && gr.Evidence["truncated"] == false {
				still = append(still, id)
				continue
			}
			return rec, err
		}
		g := object(object(gr.data())["data"])
		if value, ok := g["id"]; ok && value != id {
			return rec, errors.New("generation mismatch")
		}
		f, ok := g["total_cost"].(float64)
		if !ok {
			return rec, errors.New("missing generation cost")
		}
		cost += f
		if p := entry.Str(g["provider_name"]); p != "" {
			n, _ := providers[p].(float64)
			providers[p] = n + 1
		}
		got = append(got, map[string]any{"id": id, "provider": g["provider_name"], "model": g["model"], "total_cost": g["total_cost"],
			"usage": fields(g, "tokens_prompt", "tokens_completion", "native_tokens_prompt", "native_tokens_completion", "native_tokens_reasoning", "native_tokens_cached")})
	}
	if len(still) > 0 {
		rec.Issues = append(rec.Issues, "generation records pending retry")
	}
	sort.SliceStable(got, func(a, b int) bool {
		return entry.Str(got[a].(map[string]any)["id"]) < entry.Str(got[b].(map[string]any)["id"])
	})
	if still == nil {
		still = []any{}
	}
	rec.Summary["generations"] = map[string]any{"count": float64(len(got)), "total_cost": cost,
		"providers": providers, "calls": got, "pending": still}
	rec.Cursor = map[string]any{"through_seq": float64(through), "pending": still}
	return rec, nil
}
