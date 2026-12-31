package collect

import (
	"net/url"
	"strings"
)

// Vendor tokens are scoped to one API, never to an operator-provided host
// with a similar name or an unrelated path on that host.
func endpoint(base, host, path string) bool {
	u, err := url.Parse(base)
	return err == nil && safeURL(u) && u.Scheme == "https" && strings.EqualFold(u.Hostname(), host) &&
		originPort(u) == "443" && !strings.ContainsAny(base, "?#") && strings.TrimRight(u.EscapedPath(), "/") == path
}

func IsOpenRouter(base string) bool { return endpoint(base, "openrouter.ai", "/api/v1") }

func local(u *url.URL) bool { return u.Hostname() == "127.0.0.1" || u.Hostname() == "::1" }

// Only an exact loopback origin with no path prefix is eligible for local
// fixtures. Both http and httptest's pinned TLS client are supported.
func LocalFixture(base string) bool {
	u, err := url.Parse(base)
	return err == nil && safeURL(u) && local(u) && !strings.ContainsAny(base, "?#") && (u.EscapedPath() == "" || u.EscapedPath() == "/")
}

func host(base string) string {
	u, err := url.Parse(base)
	if err != nil || !safeURL(u) {
		return ""
	}
	return u.Host
}

func component(s string) bool {
	if s == "" || len(s) > 160 || s == "." || s == ".." {
		return false
	}
	for _, c := range s {
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// NeedsPrivateStorage avoids extending Source for existing test doubles.
func NeedsPrivateStorage(src Source) bool {
	switch s := src.(type) {
	case *OpenRouter:
		return !LocalFixture(s.Base)
	case *Phala:
		return !LocalFixture(s.Base)
	case *GitHub:
		return !LocalFixture(s.Base)
	case *Cloudflare:
		return !LocalFixture(s.Base)
	default:
		return true
	}
}
