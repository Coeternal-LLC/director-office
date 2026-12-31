package office

import (
	"strings"

	"github.com/Coeternal-LLC/director-office/go/internal/collect"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/private"
)

// CollectPrefix starts the action of every vendor record entry: "vendor record: openrouter".
const CollectPrefix = "vendor record: "

// lastCursor is where the source's last collection left off.
func lastCursor(all []entry.Entry, name string) any {
	for i := len(all) - 1; i >= 0; i-- {
		if all[i]["action"] == CollectPrefix+name {
			ev, _ := all[i]["evidence"].(map[string]any)
			return ev["cursor"]
		}
	}
	return nil
}

// Collect runs one vendor source and records it as an attestation: what was fetched (endpoint,
// TLS chain, status, response hash; see go/internal/collect), a summary naming no one, the cursor to
// resume from, and what the source cannot show. Response bodies go into the entry's private file.
// A failed run is recorded too, and the next run resumes from the old cursor.
func (o *Office) Collect(src collect.Source) (entry.Entry, error) {
	o.mu.Lock()
	cursor := lastCursor(o.Store.All(), src.Name())
	o.mu.Unlock()

	rec, err := src.Collect(cursor) // network calls, outside the lock
	outcome, next, errText := "success", any(nil), any(nil)
	var fetches []any
	part := &private.Part{}
	var summary any
	if rec != nil {
		for _, r := range rec.Responses {
			fetches = append(fetches, r.Evidence)
			part.Responses = append(part.Responses, private.ResponseBody(r.Body))
		}
		summary, next = rec.Summary, rec.Cursor
	}
	if err != nil {
		outcome, next, errText = "failure", cursor, err.Error()
	}
	gaps := make([]any, 0, len(src.Gaps()))
	for _, g := range src.Gaps() {
		gaps = append(gaps, g)
	}
	if fetches == nil {
		fetches = []any{}
	}
	return o.appendP(map[string]any{"kind": "attestation", "operation": "read", "action": CollectPrefix + src.Name(),
		"role": "service", "system": src.System(), "via": src.Host(), "outcome": outcome,
		"evidence": map[string]any{"source": src.Name(), "fetches": fetches, "summary": summary,
			"cursor_from": cursor, "cursor": next, "gaps": gaps, "error": errText}}, part)
}

// OpenRouterCalls lists the OpenRouter generation ids of logged model calls from seq from on, and
// the last seq it looked at; for collect.OpenRouter.
func (o *Office) OpenRouterCalls(from int) ([]string, int) {
	all := o.Store.All()
	var ids []string
	for i := max(from, 0); i < len(all); i++ {
		mc, ok := all[i]["model_call"].(map[string]any)
		if !ok || !strings.Contains(entry.Str(mc["base_url"]), "openrouter.ai") {
			continue
		}
		if id := entry.Str(mc["response_id"]); id != "" {
			ids = append(ids, id)
		}
	}
	return ids, len(all) - 1
}
