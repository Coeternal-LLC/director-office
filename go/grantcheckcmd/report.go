package grantcheckcmd

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

const (
	sites        = "com.cloudflare.api.account.{sites_account_id}"
	zones        = "com.cloudflare.api.account.zone.*"
	accountScope = "Sites account"
	zoneScope    = "all Sites zones"
	unresolved   = "unresolved scope"
)

func scope(resources any) (string, error) {
	m, ok := resources.(map[string]any)
	if !ok {
		return "", errors.New("resources must be an object")
	}
	if len(m) == 0 {
		return "", errors.New("empty resources")
	}
	if len(m) == 1 {
		if m[sites] == "*" {
			return accountScope, nil
		}
		if nested, ok := m[sites].(map[string]any); ok && len(nested) == 1 && nested[zones] == "*" {
			return zoneScope, nil
		}
	}
	return unresolved, nil
}

// These labels and proposals describe the draft reference template. No
// provider permission identifier or real account is accepted as an alias.
const (
	service     = "4.2 service changes"
	custody     = "4.3 domain custody"
	logs        = "4.3 log access"
	zoneChanges = "4.3 zone changes"
	spending    = "4.4 spending"
	credentials = "6.5 credential control"
	unknown     = "unclassified"
)

var proposal = map[string]string{
	service:     "Bind releases and data writes to named projects. Check service permissions, cost and continuing authority.",
	custody:     "Reserve registration and root-domain administration outside project access.",
	logs:        "Verify visibility excludes unrelated customer data and independent records. Read access alone does not imply control.",
	zoneChanges: "Constrain changes to assigned subdomains. Exclude root DNS, mail routing and recovery.",
	spending:    "Route purchases through a capped budget including existing commitments and renewals.",
	credentials: "Keep account ownership, recovery and privileged credential issuance separate.",
	unknown:     "Review unknown rights and resource shapes before issue.",
}

func gap(group, width string) string {
	switch group {
	case "Billing Write":
		return spending
	case "Registrar Domains Admin":
		return custody
	case "Account API Tokens Write", "Account Settings Write", "Members Write":
		return credentials
	case "DNS Write", "Zone Settings Write", "SSL and Certificates Write", "Cache Purge",
		"Workers Routes Write", "Zone WAF Write", "Zone Transform Rules Write":
		return zoneChanges
	case "Workers Admin", "Workers Namespace Admin", "Workers KV Storage Write", "Workers R2 Storage Write",
		"D1 Write", "Queues Write", "Images Write", "Pages Write", "Turnstile Sites Write":
		return service
	case "Workers Tail Read", "Workers Observability Read", "Audit Logs Read":
		return logs
	case "Zone Read":
		if width == zoneScope {
			return ""
		}
	}
	return unknown
}

type findings map[string]map[string]struct{}

func (f findings) add(rule, group string) {
	if f[rule] == nil {
		f[rule] = map[string]struct{}{}
	}
	f[rule][group] = struct{}{}
}

func (f findings) ordered() []map[string]any {
	out := make([]map[string]any, 0, len(f))
	for _, rule := range slices.Sorted(maps.Keys(f)) {
		out = append(out, map[string]any{"rule": rule, "allow_groups": slices.Sorted(maps.Keys(f[rule])), "proposal": proposal[rule]})
	}
	return out
}

func report(raw []byte) (map[string]any, error) {
	if len(raw) > maxBytes {
		return nil, errors.New("oversize template")
	}
	if !utf8.Valid(raw) {
		return nil, errors.New("expected UTF-8")
	}
	value, err := jcs.Decode(raw)
	if err != nil {
		return nil, errors.New("invalid template JSON")
	}
	template, _ := value.(map[string]any)
	policies, ok := template["policies"].([]any)
	if !ok {
		return nil, errors.New("expected policies array")
	}
	if len(policies) == 0 {
		return nil, errors.New("empty policies")
	}

	issues := findings{}
	counts := map[string]int{}
	denies, unrecognized := 0, 0
	for i, item := range policies {
		policy, ok := item.(map[string]any)
		if !ok {
			return nil, errors.New("invalid policy")
		}
		for field := range policy {
			switch field {
			case "effect", "permission_groups", "resources":
			default:
				return nil, fmt.Errorf("unexpected policy field at index %d", i)
			}
		}
		width, err := scope(policy["resources"])
		if err != nil {
			return nil, err
		}
		values, ok := policy["permission_groups"].([]any)
		if !ok {
			return nil, errors.New("expected permission_groups array")
		}
		groups := make([]string, len(values))
		for n, v := range values {
			name, _ := v.(string)
			if name == "" || strings.TrimSpace(name) != name {
				return nil, fmt.Errorf("invalid permission groups at index %d", i)
			}
			groups[n] = name
		}
		if len(groups) == 0 {
			return nil, fmt.Errorf("invalid permission groups at index %d", i)
		}
		switch policy["effect"] {
		case "allow":
		case "deny":
			// A deny is counted and never assumed to cancel an allow.
			denies++
			continue
		default:
			return nil, fmt.Errorf("unsupported effect at index %d", i)
		}
		counts[width] += len(groups)
		if width == unresolved {
			issues.add(unknown, "resource scope")
		}
		for _, group := range groups {
			rule := gap(group, width)
			if rule == "" {
				continue
			}
			if rule == unknown {
				unrecognized++
				group = "unrecognized group"
			}
			issues.add(rule, group)
		}
	}
	checks, err := rehearsal()
	if err != nil {
		return nil, err
	}
	result := "needs_runtime_evidence"
	if len(issues) > 0 || denies > 0 {
		result = "withhold"
	}
	sum := sha256.Sum256(raw)
	return map[string]any{
		"mode":                        "offline_template_review",
		"template_sha256":             hex.EncodeToString(sum[:]),
		"recommendation":              result,
		"allow_group_counts":          counts,
		"unknown_groups":              unrecognized,
		"deny_policies_not_evaluated": denies,
		"findings":                    issues.ordered(),
		"runtime_evidence_needed": []string{
			"Confirm actual site assignments, compute and traffic limits, isolation and project permissions across mail, repositories, recovery and persistent services.",
			"Verify aggregate cost reservation at execution and direct spending restrictions.",
			"Verify session and token withdrawal on replacement, including cached access and pending jobs.",
		},
		"synthetic_project_checks": checks,
	}, nil
}
