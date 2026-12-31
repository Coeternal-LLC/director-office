package office

import (
	"errors"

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

	var rec *collect.Record
	var err error
	if o.Private == nil && collect.NeedsPrivateStorage(src) {
		err = errors.New("vendor collection needs private storage")
	} else {
		rec, err = src.Collect(cursor) // network calls, outside the lock
	}
	outcome, next, errText := "success", any(nil), any(nil)
	var fetches []any
	part := &private.Part{}
	var summary any
	issues := []string{}
	if rec != nil {
		retained := map[string]bool{}
		if len(rec.Issues) > 0 {
			issues = rec.Issues
			outcome, errText = "unknown", "incomplete coverage. See evidence issues"
		}
		for _, r := range rec.Responses {
			fetches = append(fetches, r.Evidence)
			digest := entry.Str(r.Evidence["response_sha256"])
			if !retained[digest] || digest == "" {
				part.Responses = append(part.Responses, private.ResponseBody(r.Body))
				retained[digest] = true
			}
		}
		summary, next = rec.Summary, rec.Cursor
	}
	if err != nil {
		outcome, next, errText = "failure", cursor, "collection failed, inspect source status and retained cursor"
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
			"cursor_from": cursor, "cursor": next, "gaps": gaps, "issues": issues, "error": errText}}, part)
}

// OpenRouterCalls lists the OpenRouter generation ids of logged model calls from seq from on, and
// the last seq it looked at; for collect.OpenRouter.
func (o *Office) OpenRouterCalls(from int) ([]string, int) {
	all := o.Store.All()
	// A generation can be referenced by more than one logged model call.
	seen := map[string]bool{}
	for _, e := range all {
		if e["action"] != CollectPrefix+"openrouter" {
			continue
		}
		ev, _ := e["evidence"].(map[string]any)
		summary, _ := ev["summary"].(map[string]any)
		generations, _ := summary["generations"].(map[string]any)
		// A deferred backlog can revisit this range. Preserve explicit
		// terminal gaps without starting a new retry cycle.
		missing, _ := generations["unavailable"].([]any)
		for _, id := range missing {
			seen[entry.Str(id)] = true
		}
		calls, _ := generations["calls"].([]any)
		for _, v := range calls {
			call, _ := v.(map[string]any)
			seen[entry.Str(call["id"])] = true
		}
	}
	var ids []string
	for i := max(from, 0); i < len(all); i++ {
		mc, ok := all[i]["model_call"].(map[string]any)
		if !ok || !collect.IsOpenRouter(entry.Str(mc["base_url"])) {
			continue
		}
		if id := entry.Str(mc["response_id"]); id != "" && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return ids, len(all) - 1
}
