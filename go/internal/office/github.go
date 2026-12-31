package office

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/ghapp"
)

// GitHub tokens: the office holds a GitHub App's private key and hands out short-lived tokens,
// each narrowed to some repositories and permissions, to named requesters (the deploy job, Claude,
// Astra). The Director does not approve each token. It approves standing grants: a requester, the
// repositories and permissions it may ask for, until a date, and how many tokens a day. Tokens
// inside a grant are then issued without asking again, and each one is logged (never the token
// itself). Limits in code sit outside the Director's reach: the permission ceiling in
// go/internal/ghapp, grants of at most MaxGrantDays, at most MaxTokensPerDay tokens a day.

const (
	MaxGrantDays    = 180
	MaxTokensPerDay = 100

	GrantQuestion = "GitHub token grant. A requester asks to be allowed to obtain short-lived GitHub tokens, " +
		"limited to the repositories and permissions below, until the date below, at most the number per day below. " +
		"Each token lasts one hour and every issue is logged. Under the charter, do you grant or deny this? " +
		"Start with `DECISION: grant` or `DECISION: deny`, then give your reasons."
	RevokeQuestion = "GitHub token grant revocation. Someone asks to end the standing grant below before its date. " +
		"Under the charter, do you revoke it? Start with `DECISION: revoke` or `DECISION: keep`, then give your reasons."

	TokenAction = "issued GitHub token"
)

// Grant is a standing permission for one requester to obtain GitHub tokens.
type Grant struct {
	Seq          int               `json:"seq"` // the Director result that granted it
	Requester    string            `json:"requester"`
	Repositories []string          `json:"repositories"`
	Permissions  map[string]string `json:"permissions"`
	Until        string            `json:"until"` // YYYY-MM-DD, inclusive, UTC
	PerDay       int               `json:"per_day"`
	Purpose      string            `json:"purpose"`
}

var dateRE = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

// CheckGrant reports why a proposed grant is outside the code's limits, or "".
func CheckGrant(g Grant, requesters []string, now time.Time) string {
	if !slices.Contains(requesters, g.Requester) {
		return fmt.Sprintf("requester %q is not known to the office (known: %v)", g.Requester, requesters)
	}
	if why := ghapp.CheckScope(g.Repositories, g.Permissions); why != "" {
		return why
	}
	if !dateRE.MatchString(g.Until) {
		return "until must be a date, YYYY-MM-DD"
	}
	until, err := time.Parse("2006-01-02", g.Until)
	if err != nil {
		return "until must be a date, YYYY-MM-DD"
	}
	today := now.UTC().Truncate(24 * time.Hour)
	if until.Before(today) {
		return "until is in the past"
	}
	if until.Sub(today) > MaxGrantDays*24*time.Hour {
		return fmt.Sprintf("until is more than %d days away", MaxGrantDays)
	}
	if g.PerDay < 1 || g.PerDay > MaxTokensPerDay {
		return fmt.Sprintf("per_day must be 1 to %d", MaxTokensPerDay)
	}
	if len(g.Purpose) == 0 || len(g.Purpose) > 500 {
		return "say the purpose, in at most 500 characters"
	}
	return ""
}

func grantMap(g Grant) map[string]any {
	perms := map[string]any{}
	for k, v := range g.Permissions {
		perms[k] = v
	}
	repos := []any{}
	for _, r := range g.Repositories {
		repos = append(repos, r)
	}
	return map[string]any{"requester": g.Requester, "repositories": repos, "permissions": perms,
		"until": g.Until, "per_day": g.PerDay, "purpose": g.Purpose}
}

func grantFrom(m map[string]any) (Grant, bool) {
	g := Grant{Requester: entry.Str(m["requester"]), Until: entry.Str(m["until"]), Purpose: entry.Str(m["purpose"]),
		Permissions: map[string]string{}}
	n, ok := entry.Int(m["per_day"])
	g.PerDay = n
	rs, ok2 := m["repositories"].([]any)
	ps, ok3 := m["permissions"].(map[string]any)
	if !ok || !ok2 || !ok3 {
		return g, false
	}
	for _, r := range rs {
		g.Repositories = append(g.Repositories, entry.Str(r))
	}
	for k, v := range ps {
		g.Permissions[k] = entry.Str(v)
	}
	return g, true
}

// directorDecisions returns, for each Director intent whose context holds key, the context value
// and the decision of its successful result.
func directorDecisions(all []entry.Entry, key string) (out []struct {
	ctx       map[string]any
	resultSeq int
	decision  string
}) {
	results := map[int]entry.Entry{}
	for _, e := range all {
		if e["kind"] == "result" && e["role"] == "director" {
			r, _ := e["refers_to"].(map[string]any)
			if s, ok := entry.Int(r["seq"]); ok {
				results[s] = e
			}
		}
	}
	for _, e := range all {
		if e["kind"] != "intent" || e["role"] != "director" {
			continue
		}
		in, _ := e["input"].(map[string]any)
		req, _ := in["request"].(map[string]any)
		ctx, _ := req["context"].(map[string]any)
		v, ok := ctx[key].(map[string]any)
		if !ok {
			continue
		}
		seq, _ := entry.Int(e["seq"])
		res, ok := results[seq]
		if !ok || res["outcome"] != "success" {
			continue
		}
		rs, _ := entry.Int(res["seq"])
		out = append(out, struct {
			ctx       map[string]any
			resultSeq int
			decision  string
		}{v, rs, Decision(res)})
	}
	return out
}

// Grants returns the grants in force now: granted by the Director, not past their date, and not
// revoked, oldest first.
func Grants(all []entry.Entry, now time.Time) []Grant {
	revoked := map[int]bool{}
	for _, d := range directorDecisions(all, "github_grant_revoke") {
		if d.decision == "revoke" {
			if s, ok := entry.Int(d.ctx["grant_seq"]); ok {
				revoked[s] = true
			}
		}
	}
	today := now.UTC().Format("2006-01-02")
	var out []Grant
	for _, d := range directorDecisions(all, "github_grant") {
		if d.decision != "grant" || revoked[d.resultSeq] {
			continue
		}
		g, ok := grantFrom(d.ctx)
		if !ok || g.Until < today || CheckGrant(g, []string{g.Requester}, now) != "" {
			continue
		}
		g.Seq = d.resultSeq
		out = append(out, g)
	}
	return out
}

// GitHubRequesters is who may hold grants: the office's callers and its Actions OIDC rules.
func (o *Office) GitHubRequesters() []string {
	out := slices.Clone(o.GitHubNames)
	sort.Strings(out)
	return slices.Compact(out)
}

// ProposeGrant checks a grant against the code's limits and asks the Director to decide it.
func (o *Office) ProposeGrant(caller string, g Grant) (intent, result entry.Entry, refused string, err error) {
	if o.GitHub == nil {
		return nil, nil, "GitHub tokens are off: no App key configured", nil
	}
	if why := CheckGrant(g, o.GitHubRequesters(), time.Now()); why != "" {
		return nil, nil, why, nil
	}
	intent, result, err = o.Decide(caller, map[string]any{"question": GrantQuestion,
		"context": map[string]any{"github_grant": grantMap(g), "organization": o.GitHub.Org,
			"permission_ceiling": ceilingMap()}})
	return intent, result, "", err
}

// ProposeRevoke asks the Director to end a grant early.
func (o *Office) ProposeRevoke(caller string, grantSeq int, reason string) (intent, result entry.Entry, refused string, err error) {
	var found *Grant
	for _, g := range Grants(o.Store.All(), time.Now()) {
		if g.Seq == grantSeq {
			found = &g
			break
		}
	}
	if found == nil {
		return nil, nil, fmt.Sprintf("no grant in force with seq %d", grantSeq), nil
	}
	intent, result, err = o.Decide(caller, map[string]any{"question": RevokeQuestion,
		"context": map[string]any{"github_grant_revoke": map[string]any{"grant_seq": grantSeq, "reason": reason},
			"grant": grantMap(*found)}})
	return intent, result, "", err
}

func ceilingMap() map[string]any {
	m := map[string]any{}
	for k, v := range ghapp.Ceiling {
		m[k] = v
	}
	return m
}

// issuedToday counts tokens issued under a grant in the last 24 hours.
func issuedToday(all []entry.Entry, grantSeq int, now time.Time) int {
	n := 0
	for i := len(all) - 1; i >= 0; i-- {
		e := all[i]
		if e["kind"] != "intent" || e["action"] != TokenAction {
			continue
		}
		t, err := time.Parse("2006-01-02T15:04:05.000-07:00", entry.Str(e["time"]))
		if err == nil && now.Sub(t) > 24*time.Hour {
			break
		}
		in, _ := e["input"].(map[string]any)
		if s, _ := entry.Int(in["grant_seq"]); s == grantSeq {
			n++
		}
	}
	return n
}

// IssueToken mints a token for requester under grant grantSeq. repos and perms default to the
// whole grant; given, they must sit inside it. The token is returned to the caller and never
// written anywhere.
func (o *Office) IssueToken(requester string, grantSeq int, repos []string, perms map[string]string) (ghapp.Token, entry.Entry, string, error) {
	if o.GitHub == nil {
		return ghapp.Token{}, nil, "GitHub tokens are off: no App key configured", nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	all := o.Store.All()
	now := time.Now()
	var g *Grant
	for _, x := range Grants(all, now) {
		if x.Seq == grantSeq {
			g = &x
			break
		}
	}
	if g == nil {
		return ghapp.Token{}, nil, fmt.Sprintf("no grant in force with seq %d", grantSeq), nil
	}
	if g.Requester != requester {
		return ghapp.Token{}, nil, fmt.Sprintf("grant %d is for %s, not %s", grantSeq, g.Requester, requester), nil
	}
	if len(repos) == 0 {
		repos = g.Repositories
	}
	if len(perms) == 0 {
		perms = g.Permissions
	}
	if !ghapp.Within(repos, perms, g.Repositories, g.Permissions) {
		return ghapp.Token{}, nil, fmt.Sprintf("asked for more than grant %d allows", grantSeq), nil
	}
	if n := issuedToday(all, grantSeq, now); n >= g.PerDay {
		return ghapp.Token{}, nil, fmt.Sprintf("grant %d allows %d tokens a day; %d issued in the last 24 hours", grantSeq, g.PerDay, n), nil
	}
	common := map[string]any{"operation": "create", "action": TokenAction, "role": "service",
		"system": "GitHub App " + o.GitHub.ClientID, "via": hostOf(o.GitHub.API)}
	with := func(extra map[string]any) map[string]any {
		m := map[string]any{}
		for k, v := range common {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	permsAny := map[string]any{}
	for k, v := range perms {
		permsAny[k] = v
	}
	reposAny := []any{}
	for _, r := range repos {
		reposAny = append(reposAny, r)
	}
	intent, err := o.appendEntry(with(map[string]any{"kind": "intent", "outcome": "pending",
		"refers_to": map[string]any{"seq": grantSeq, "relation": "follows"},
		"input": map[string]any{"requester": requester, "grant_seq": grantSeq, "organization": o.GitHub.Org,
			"repositories": reposAny, "permissions": permsAny}}))
	if err != nil {
		return ghapp.Token{}, nil, "", err
	}
	tok, mintErr := o.GitHub.Mint(repos, perms)
	if mintErr == nil {
		o.Guard.Add(tok.Value) // never in an entry or a private file, whatever happens later
	}
	iseq, _ := entry.Int(intent["seq"])
	out, outcome := map[string]any{}, "success"
	if mintErr != nil {
		out["error"], outcome = mintErr.Error(), "failure"
	} else {
		gp := map[string]any{}
		for k, v := range tok.Permissions {
			gp[k] = v
		}
		gr := []any{}
		for _, r := range tok.Repositories {
			gr = append(gr, r)
		}
		out["expires_at"], out["permissions"], out["repositories"] = tok.ExpiresAt, gp, gr
	}
	result, err := o.appendEntry(with(map[string]any{"kind": "result", "outcome": outcome,
		"refers_to": map[string]any{"seq": iseq, "relation": "completes"}, "output": out}))
	if mintErr != nil {
		return ghapp.Token{}, result, "", mintErr
	}
	if err != nil {
		return ghapp.Token{}, nil, "", fmt.Errorf("token minted but its result entry failed, so it is not handed out: %w", err)
	}
	return tok, result, "", nil
}
