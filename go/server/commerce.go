package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/Coeternal-LLC/director-office/go/internal/core"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/storefront"
	"github.com/Coeternal-LLC/director-office/go/internal/tools"
)

type commerce struct {
	config    json.RawMessage
	permit    func(string) bool
	policy    operations
	store     storefront.Store
	control   string
	desk      *counterDesk
	mu        sync.Mutex
	digest    string
	published storefront.Catalog
}

var invalidCommerce = errors.New("check pinned commerce policy, signer and checkpoint")

func newCommerce(env tools.Env) (*commerce, error) {
	path, pin, checkpoint, socket := env("COMMERCE_FILE"), env("COMMERCE_SHA256"), env("COMMERCE_STATE_DIR"), env("DSTACK_SOCKET")
	if path == "" && pin == "" && checkpoint == "" {
		return nil, nil
	}
	if !filepath.IsAbs(path) || !filepath.IsAbs(checkpoint) || !filepath.IsAbs(socket) {
		return nil, invalidCommerce
	}
	raw, err := os.ReadFile(path)
	sum := sha256.Sum256(raw)
	if err != nil || len(raw) > 1<<20 || hex.EncodeToString(sum[:]) != pin {
		return nil, invalidCommerce
	}
	defer clear(raw)
	v, err := jcs.Decode(raw)
	p, ok := v.(map[string]any)
	if err != nil || !ok {
		return nil, invalidCommerce
	}
	get := func(key string) string { s, _ := p[key].(string); return s }
	c := &commerce{policy: operations{path: path, digest: sum}, control: get("control_origin"), store: storefront.Store{Name: get("name"), PublicOrigin: get("public_origin"), CheckoutOrigin: get("checkout_origin")}}
	seen := map[string]bool{}
	origins := []string{c.control, c.store.PublicOrigin, c.store.CheckoutOrigin}
	if v, ok := p["counter"]; ok {
		packet, _ := v.(map[string]any)
		c.desk, err = newDesk(env, packet)
		if err != nil {
			return nil, invalidCommerce
		}
		origins = append(origins, c.desk.form.Origin)
	} else if env("COUNTER_STRIPE_KEY") != "" {
		return nil, invalidCommerce
	}
	for _, s := range origins {
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" || "https://"+u.Hostname() != s || strings.HasSuffix(s, ".") ||
			net.ParseIP(u.Hostname()) != nil || s != strings.ToLower(s) || seen[s] {
			return nil, invalidCommerce
		}
		seen[s] = true
	}
	if _, err := storefront.NewCheckout(c.store, retail{}, nil); err != nil {
		return nil, invalidCommerce
	}
	c.config, err = jcs.Marshal(map[string]any{"policy": path, "pin": pin, "checkpoint": checkpoint, "socket": socket})
	if err != nil {
		return nil, invalidCommerce
	}
	return c, nil
}

// Only public views cross the pipe on reads. A single call under the Rust
// writer lock performs both admission and the durable signed append.
type retail struct {
	client   *core.Client
	settings *commerce
}

func (b retail) call(ctx context.Context, a map[string]any, out any) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	// During a stop only the dedicated private status query and signed
	// withdrawals reach the writer. Rust also checks both pins under lock.
	if !(a["op"] == "lookup" && a["retry"] == nil) && (!b.settings.policy.permit("1.5") || b.settings.permit != nil && !b.settings.permit("1.5")) {
		if a["op"] != "control" {
			return invalidCommerce
		}
		a["op"] = "withdraw"
	}
	return b.client.Call("commerce", a, out)
}
func (b retail) Catalog(ctx context.Context) (storefront.Catalog, error) {
	// Only immutable bytes are cached. The core checks grant, deadline
	// and each stock count on every read, including a warm cache.
	c := b.settings
	c.mu.Lock()
	defer c.mu.Unlock()
	var v struct {
		storefront.Catalog
		Digest    string
		Available []bool
	}
	if err := b.call(ctx, map[string]any{"op": "catalog", "known": c.digest}, &v); err != nil {
		return storefront.Catalog{}, err
	}
	if !v.Open {
		c.digest, c.published = "", storefront.Catalog{}
		return v.Catalog, nil
	}
	if v.Digest == "" {
		return storefront.Catalog{}, invalidCommerce
	}
	if v.Digest != c.digest {
		c.digest, c.published = v.Digest, v.Catalog
		return v.Catalog, nil
	}
	out := c.published
	if v.Available == nil || len(v.Available) != len(out.Listings) {
		return storefront.Catalog{}, invalidCommerce
	}
	out.Listings = slices.Clone(out.Listings)
	for i, ok := range v.Available {
		out.Listings[i].Available = ok
	}
	return out, nil
}
func (b retail) Lookup(ctx context.Context, key string, q *storefront.OrderRequest) (*storefront.Order, error) {
	var v *storefront.Order
	args := map[string]any{"op": "lookup", "token": key}
	if q != nil {
		args["retry"] = q
	}
	err := b.call(ctx, args, &v)
	return v, err
}
func (b retail) Accept(ctx context.Context, q storefront.OrderRequest) (storefront.Order, bool, error) {
	var v struct {
		Order   storefront.Order
		Created bool
	}
	err := b.call(ctx, map[string]any{"op": "accept", "request": q}, &v)
	return v.Order, v.Created, err
}

func (b retail) control(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost || r.URL.RequestURI() != "/apply" || len(r.Header.Values("Origin")) != 0 ||
		len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" ||
		len(r.Header.Values("Content-Encoding")) > 0 || len(r.Header.Values("Host")) != 0 {
		http.NotFound(w, r)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 5<<20))
	if err == nil {
		packet, e := jcs.Decode(raw)
		var result map[string]any
		if e == nil && b.call(r.Context(), map[string]any{"op": "control", "packet": packet}, &result) == nil {
			writeJSON(w, http.StatusOK, result)
			return
		}
	}
	http.Error(w, "No change confirmed. Check the signed revision.", http.StatusConflict)
}

func (c *commerce) handler(client *core.Client, fallback http.Handler) http.Handler {
	b := retail{client, c}
	flow, err := storefront.NewCheckout(c.store, b, nil)
	if err != nil {
		return http.NotFoundHandler()
	}
	shop, err := storefront.New(c.store, flow)
	if err != nil {
		return http.NotFoundHandler()
	}
	var desk http.Handler
	if c.desk != nil {
		desk, err = c.desk.handler(b)
		if err != nil {
			return http.NotFoundHandler()
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, _, _ := strings.Cut(r.Host, ":")
		origin := "https://" + strings.ToLower(strings.TrimRight(name, "."))
		if desk != nil && origin == c.desk.form.Origin {
			desk.ServeHTTP(w, r)
			return
		}
		switch origin {
		case c.control:
			if "https://"+r.Host != origin {
				http.NotFound(w, r)
				return
			}
			b.control(w, r)
		case c.store.PublicOrigin, c.store.CheckoutOrigin:
			shop.ServeHTTP(w, r)
		default:
			fallback.ServeHTTP(w, r)
		}
	})
}
