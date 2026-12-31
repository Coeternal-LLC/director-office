package collect

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
)

// No ambient proxies, cookies, or automatic decompression. A caller can
// provide a transport for its own TLS roots or a local fixture.
var direct = &http.Transport{DisableCompression: true, IdleConnTimeout: 90 * time.Second}

func originPort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

func sameOrigin(a, b *url.URL) bool {
	return a.Scheme == b.Scheme && strings.EqualFold(a.Hostname(), b.Hostname()) && originPort(a) == originPort(b)
}

func safeURL(u *url.URL) bool {
	return u != nil && u.User == nil && u.Fragment == "" && u.Hostname() != "" &&
		(u.Scheme == "https" || (u.Scheme == "http" && local(u)))
}

func logRedirect(original, current, next *url.URL, withHeaders bool) bool {
	if original.Scheme != "https" || !strings.EqualFold(original.Hostname(), "api.github.com") || originPort(original) != "443" || next.Scheme != "https" || originPort(next) != "443" {
		return false
	}
	if withHeaders && !(strings.HasPrefix(current.Path, "/repos/") && strings.Contains(current.Path, "/actions/runs/") && strings.HasSuffix(current.Path, "/logs")) {
		return false
	}
	host := strings.ToLower(next.Hostname())
	return strings.HasSuffix(host, ".githubusercontent.com") || strings.HasSuffix(host, ".blob.core.windows.net") || strings.HasSuffix(host, ".github.com")
}

// Get follows a bounded chain under one deadline. Rebuild requests from
// scratch: no Referer on signed links, and no restoration of credentials
// even if a log-storage redirect later leads back to the original API.
func Get(hc *http.Client, rawURL string, header http.Header) (*Response, error) {
	original, err := url.Parse(rawURL)
	if err != nil || !safeURL(original) || strings.Contains(rawURL, "#") {
		return nil, errors.New("invalid vendor URL")
	}
	timeout := time.Minute
	var tr http.RoundTripper = direct
	if hc != nil {
		if hc.Transport != nil {
			tr = hc.Transport
		}
		if hc.Timeout > 0 && hc.Timeout < timeout {
			timeout = hc.Timeout
		}
	}
	started := entry.Now()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	current, withHeaders := original, true
	var via []*http.Request
	for range 10 {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, current.String(), nil)
		if err != nil {
			return nil, errors.New("invalid vendor request")
		}
		if withHeaders {
			for k, vs := range header {
				for _, v := range vs {
					req.Header.Add(k, v)
				}
			}
		}
		req.Header.Set("User-Agent", "coeternal-director-office")
		req.Header.Set("Accept-Encoding", "gzip")
		if len(via) > 0 && hc != nil && hc.CheckRedirect != nil && hc.CheckRedirect(req.Clone(ctx), via) != nil {
			return nil, errors.New("vendor redirect declined")
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			return nil, errors.New("vendor transport failed")
		}
		switch resp.StatusCode {
		case 301, 302, 303, 307, 308:
			if locations := resp.Header.Values("Location"); len(locations) > 0 {
				resp.Body.Close()
				loc := locations[0]
				next, err := current.Parse(loc)
				if len(locations) != 1 || loc == "" || err != nil || !safeURL(next) || strings.Contains(loc, "#") {
					return nil, errors.New("unsafe vendor redirect")
				}
				if !sameOrigin(original, next) {
					if !logRedirect(original, current, next, withHeaders) {
						return nil, errors.New("unexpected cross-origin vendor redirect")
					}
					withHeaders = false
				}
				via = append(via, req)
				current = next
				continue
			}
		}
		defer resp.Body.Close()
		body, truncated, err := responseBody(resp)
		if err != nil {
			return nil, errors.New("invalid vendor response body")
		}
		sum := sha256.Sum256(body)
		keys := make([]string, 0, len(header))
		for k := range header {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var names []any
		for _, k := range keys {
			names = append(names, k)
		}
		endpoint := original.Scheme + "://" + original.Host + original.EscapedPath()
		ev := map[string]any{"endpoint": endpoint, "method": "GET", "started_at": started, "finished_at": entry.Now(),
			"http_status": float64(resp.StatusCode), "response_sha256": hex.EncodeToString(sum[:]),
			"response_bytes": float64(len(body)), "truncated": truncated, "request_header_names": names,
			"tls": TLSEvidence(resp.TLS)}
		return &Response{Body: body, Evidence: ev}, nil
	}
	return nil, errors.New("vendor redirect limit reached")
}

// Bound compressed bytes independently of decompressed data. Never attest
// an incomplete gzip stream as successful, even if its first member was small.
func responseBody(resp *http.Response) ([]byte, bool, error) {
	var src io.Reader = resp.Body
	if len(resp.Header.Values("Content-Encoding")) > 1 || resp.Uncompressed {
		return nil, false, errors.New("ambiguous encoding")
	}
	switch strings.ToLower(resp.Header.Get("Content-Encoding")) {
	case "", "identity":
	case "gzip":
		wire := &io.LimitedReader{R: src, N: 2*MaxBody + 1}
		gz, err := gzip.NewReader(wire)
		if err != nil {
			return nil, false, err
		}
		defer gz.Close()
		src = gz
		data, err := io.ReadAll(io.LimitReader(src, MaxBody+1))
		if wire.N == 0 {
			return nil, false, errors.New("compressed body too large")
		}
		if err != nil {
			return nil, false, err
		}
		return data[:min(len(data), MaxBody)], len(data) > MaxBody, nil
	default:
		return nil, false, errors.New("unsupported encoding")
	}
	data, err := io.ReadAll(io.LimitReader(src, MaxBody+1))
	return data[:min(len(data), MaxBody)], len(data) > MaxBody, err
}
