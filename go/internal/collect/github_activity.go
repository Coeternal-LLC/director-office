package collect

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
)

// GitHub activity: who changed what in each repo. This is what operators otherwise log by hand
// (pushes, merges, pull requests, branches, releases), recorded from GitHub's own feeds instead.
//
//   - /repos/{repo}/activity: every change to a branch or tag (push, force push, branch created
//     or deleted, pull request merge), with the commits before and after.
//   - /repos/{repo}/events: pull requests opened, closed or merged, reviews, branches and tags
//     created or deleted, releases and issues. Pushes come from the activity feed instead.
//
// People appear in the public summary only by operator name (Operators maps a GitHub login to
// the name in the operator registry, e.g. "rachel"); any other person appears as a hash of their
// login. Bots and apps appear by login. Commit author emails and the raw feeds stay in the
// entry's private file. Each feed's cursor is the highest id seen, so nothing is recorded twice.

// eventKinds are the /events types kept, and the payload fields kept from each.
var eventKinds = map[string]bool{"PullRequestEvent": true, "PullRequestReviewEvent": true, "CreateEvent": true,
	"DeleteEvent": true, "ReleaseEvent": true, "IssuesEvent": true, "MemberEvent": true, "PublicEvent": true}

// actorName is how a GitHub account appears in the public summary.
func (g *GitHub) actorName(actor map[string]any) string {
	login := entry.Str(actor["login"])
	if login == "" {
		return "unknown"
	}
	if name, ok := g.Operators[strings.ToLower(login)]; ok {
		return "operator/" + name
	}
	if strings.HasSuffix(login, "[bot]") || actor["type"] == "Bot" {
		return login
	}
	sum := sha256.Sum256([]byte(strings.ToLower(login)))
	return "user/" + hex.EncodeToString(sum[:6])
}

// idOf reads a feed item's id, which GitHub sends as a number (activity) or a string (events).
func idOf(v any) int64 {
	switch x := v.(type) {
	case float64:
		return int64(x)
	case string:
		var n int64
		fmt.Sscan(x, &n)
		return n
	}
	return 0
}

// activity records the repo's branch and tag changes and its events since the cursor.
func (g *GitHub) activity(repo string, c, next map[string]any, rec *Record) (map[string]any, error) {
	out := map[string]any{}

	// Branch and tag changes.
	key := "activity/" + repo
	after := idOf(c[key])
	next[key] = float64(after)
	r, err := g.get("/repos/" + repo + "/activity?per_page=100&direction=desc")
	if err != nil {
		return out, err
	}
	rec.Responses = append(rec.Responses, r)
	if !CertainOK(r) {
		out["ref_changes"] = Errorf(r).Error()
	} else {
		var items []map[string]any
		json.Unmarshal(r.Body, &items)
		sort.SliceStable(items, func(a, b int) bool { return idOf(items[a]["id"]) < idOf(items[b]["id"]) })
		changes := []any{}
		for _, it := range items {
			id := idOf(it["id"])
			if id <= after {
				continue
			}
			actor, _ := it["actor"].(map[string]any)
			changes = append(changes, map[string]any{"id": float64(id), "time": it["timestamp"],
				"type": it["activity_type"], "ref": it["ref"], "before": it["before"], "after": it["after"],
				"by": g.actorName(actor)})
			next[key] = float64(id)
		}
		out["ref_changes"] = changes
	}

	// Pull requests, reviews, branches, releases, issues.
	key = "events/" + repo
	after = idOf(c[key])
	next[key] = float64(after)
	r, err = g.get("/repos/" + repo + "/events?per_page=100")
	if err != nil {
		return out, err
	}
	rec.Responses = append(rec.Responses, r)
	if !CertainOK(r) {
		out["events"] = Errorf(r).Error()
		return out, nil
	}
	var items []map[string]any
	json.Unmarshal(r.Body, &items)
	sort.SliceStable(items, func(a, b int) bool { return idOf(items[a]["id"]) < idOf(items[b]["id"]) })
	events := []any{}
	for _, it := range items {
		id := idOf(it["id"])
		if id <= after {
			continue
		}
		next[key] = float64(id)
		kind := entry.Str(it["type"])
		if !eventKinds[kind] {
			continue
		}
		actor, _ := it["actor"].(map[string]any)
		ev := map[string]any{"id": float64(id), "time": it["created_at"], "type": kind, "by": g.actorName(actor)}
		p, _ := it["payload"].(map[string]any)
		ev["action"] = p["action"]
		switch kind {
		case "PullRequestEvent", "PullRequestReviewEvent":
			pr, _ := p["pull_request"].(map[string]any)
			ev["number"], ev["title"], ev["merged"] = pr["number"], pr["title"], pr["merged"]
			if head, ok := pr["head"].(map[string]any); ok {
				ev["head"] = head["ref"]
			}
			if base, ok := pr["base"].(map[string]any); ok {
				ev["base"] = base["ref"]
			}
			if rv, ok := p["review"].(map[string]any); ok {
				ev["review_state"] = rv["state"]
			}
		case "CreateEvent", "DeleteEvent":
			ev["ref_type"], ev["ref"] = p["ref_type"], p["ref"]
		case "ReleaseEvent":
			if rl, ok := p["release"].(map[string]any); ok {
				ev["tag"] = rl["tag_name"]
			}
		case "IssuesEvent":
			if is, ok := p["issue"].(map[string]any); ok {
				ev["number"], ev["title"] = is["number"], is["title"]
			}
		case "MemberEvent":
			if m, ok := p["member"].(map[string]any); ok {
				ev["member"] = g.actorName(m)
			}
		}
		for k, v := range ev {
			if v == nil {
				delete(ev, k)
			}
		}
		events = append(events, ev)
	}
	out["events"] = events
	return out, nil
}
