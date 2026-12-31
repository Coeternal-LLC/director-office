package storefront

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

var (
	slug   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	digest = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func origin(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" &&
		s == "https://"+u.Host && u.Host == strings.ToLower(u.Host) &&
		!strings.HasSuffix(u.Host, ":") && u.Port() != "443" && net.ParseIP(u.Hostname()) == nil
}

func validStore(s Store) bool {
	return s.Name != "" && origin(s.PublicOrigin) && origin(s.CheckoutOrigin) && s.PublicOrigin != s.CheckoutOrigin &&
		(s.OfficeOrigin == "" || (origin(s.OfficeOrigin) && s.OfficeOrigin != s.PublicOrigin && s.OfficeOrigin != s.CheckoutOrigin))
}

type handler struct {
	store Store
	core  Core
}

// New returns a handler for two assigned, isolated hosts. Mount directly
// behind the trusted TLS proxy, preserving Host, before path normalization.
func New(store Store, core Core) (http.Handler, error) {
	if !validStore(store) || core == nil {
		return nil, invalid
	}
	return handler{store, core}, nil
}

const (
	htmlType = "text/html; charset=utf-8"
	jsonType = "application/json"
)

func (h handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	header := w.Header()
	header.Set("Cache-Control", "private, no-store")
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("X-Frame-Options", "DENY")
	header.Set("Content-Security-Policy", "frame-ancestors 'none'")
	body, contentType, err := h.handle(r)
	if err != nil {
		header.Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, "Order or offer unavailable. Check the details and your private link.")
		return
	}
	header.Set("Content-Type", contentType)
	_, _ = w.Write(body)
}

func (h handler) handle(r *http.Request) ([]byte, string, error) {
	path, ctx := r.URL.Path, r.Context()
	if r.URL.RequestURI() != path || len(r.Header.Values("Host")) > 0 {
		return nil, "", invalid
	}
	host := "https://" + r.Host
	if host == h.store.PublicOrigin && r.Method == http.MethodGet && path == "/" {
		c, err := h.core.Catalog(ctx)
		if err != nil {
			return nil, "", err
		}
		b, err := Page(h.store, c)
		return b, htmlType, err
	}
	if host != h.store.CheckoutOrigin {
		return nil, "", invalid
	}
	if r.Method == http.MethodGet {
		if path == "/order" {
			b, err := checkout(h.store, nil)
			return b, htmlType, err
		}
		rest, buy := strings.CutPrefix(path, "/buy/")
		sku, hash, ok := strings.Cut(rest, "/")
		if !buy || !ok || !slug.MatchString(sku) || !digest.MatchString(hash) {
			return nil, "", invalid
		}
		o, err := h.core.Offer(ctx, sku, hash)
		if err != nil || o.SKU != sku || o.OfferSHA256 != hash {
			return nil, "", invalid
		}
		b, err := checkout(h.store, &o)
		return b, htmlType, err
	}
	if r.Method != http.MethodPost || (path != "/orders" && path != "/status") {
		return nil, "", invalid
	}
	origins := r.Header.Values("Origin")
	types := r.Header.Values("Content-Type")
	if (len(origins) != 0 && (len(origins) != 1 || origins[0] != host)) ||
		len(types) != 1 || types[0] != jsonType || len(r.Header.Values("Content-Encoding")) != 0 {
		return nil, "", invalid
	}
	const max = 16 << 10
	raw, err := io.ReadAll(io.LimitReader(r.Body, max+1))
	defer clear(raw)
	if err != nil || len(raw) > max {
		return nil, "", invalid
	}
	var result Result
	if path == "/status" {
		var q struct {
			Token string `json:"token"`
		}
		if !decode(raw, &q) || !digest.MatchString(q.Token) {
			return nil, "", invalid
		}
		result, err = h.core.Status(ctx, q.Token)
	} else {
		var q OrderRequest
		if !decode(raw, &q) || !slug.MatchString(q.SKU) || !digest.MatchString(q.OfferSHA256) ||
			!digest.MatchString(q.Token) || !q.Agreed || !q.Customer.validShape() {
			return nil, "", invalid
		}
		// No preflight on a retry. The core can recognize an existing order
		// even when this offer has since been withdrawn.
		result, err = h.core.Place(ctx, q)
	}
	if err != nil || result.Signature == "" || result.Status == "" {
		return nil, "", invalid
	}
	b, err := jcs.Marshal(result)
	return b, jsonType, err
}

func (c Customer) validShape() bool {
	if c.Inscription != nil {
		return c.Address == nil && c.Email == nil
	}
	return c.Email != nil && c.Address != nil
}

// JCS rejects duplicates and trailing data. Require the exact typed shape
// too, including field case, no nulls, and no silently discarded fields.
func decode(raw []byte, dest any) bool {
	if !utf8.Valid(raw) {
		return false
	}
	want, err := jcs.Canonicalize(raw)
	if err != nil || !pairedEscapes(raw) || json.Unmarshal(raw, dest) != nil {
		return false
	}
	got, err := jcs.Marshal(dest)
	return err == nil && bytes.Equal(want, got)
}

// encoding/json replaces lone UTF-16 surrogates with U+FFFD. Never submit
// altered customer text to the core. Syntax has already been checked by JCS.
func pairedEscapes(raw []byte) bool {
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		i++
		if raw[i] != 'u' {
			continue
		}
		unit, _ := strconv.ParseUint(string(raw[i+1:i+5]), 16, 16)
		i += 4
		if unit < 0xd800 || unit > 0xdfff {
			continue
		}
		if unit > 0xdbff || i+6 >= len(raw) || string(raw[i+1:i+3]) != `\u` {
			return false
		}
		low, _ := strconv.ParseUint(string(raw[i+3:i+7]), 16, 16)
		if low < 0xdc00 || low > 0xdfff {
			return false
		}
		i += 6
	}
	return true
}
