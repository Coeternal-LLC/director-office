// Package storefront lets the manager run the wallet store (docs/wallet-store.md): list and
// unlist printed products the Director approved, read the store's state, record how an order that
// went wrong was settled, and publish the store's public page. The office sells
// (go/internal/office/walletprint.go); this toolset moves no money and calls Printify for nothing.
//
// Settings: the wallet store's own (shop.ReadStoreSettings); the toolset is on when they are right.
// Publishing also needs all of STOREFRONT_ACCOUNT_ID (Cloudflare's), STOREFRONT_BUCKET (an R2
// bucket), STOREFRONT_PUBLIC_URL (where that bucket is served), STOREFRONT_ACCESS_KEY_ID and
// STOREFRONT_SECRET_ACCESS_KEY (a token for that bucket only).
package storefront

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Coeternal-LLC/director-office/go/internal/approval"
	"github.com/Coeternal-LLC/director-office/go/internal/shop"
	"github.com/Coeternal-LLC/director-office/go/internal/tools"
)

func init() { tools.Register("storefront", New) }

// SupplyLimit is the key in list_print_product's operating parameters that caps max_supply.
const SupplyLimit = "max_supply"

const maxCopy = 4000 // characters of page text

type Storefront struct {
	log       tools.LogReader
	officeURL string
	bucket    *bucket // nil: publishing is off
	noBucket  string  // why
}

// New never returns an error for a bad setting, since that would turn the whole manager off.
func New(env tools.Env) (tools.Toolset, string, error) {
	set, why := shop.ReadStoreSettings(env)
	if why != "" {
		return nil, why, nil
	}
	s := &Storefront{officeURL: set.OfficeURL}
	s.bucket, s.noBucket = newBucket(env)
	return s, "", nil
}

func (s *Storefront) UseLog(l tools.LogReader) { s.log = l }
func (s *Storefront) Name() string             { return "storefront" }
func (s *Storefront) System() string           { return "wallet store" }
func (s *Storefront) Host() string             { return "" }

func (s *Storefront) Notes() string {
	n := "The wallet store sells printed products for test USDC, paid from the buyer's wallet. To put one on sale: get it approved and " +
		"made (printify_create_product), then list each variant you want to sell with list_print_product; no second approval is needed, " +
		"and the price is the approved one. Nothing sells until the shop limit " + approval.WalletMaxCost + " is set (set_shop_limit): an order is refused " +
		"when its item, shipping and a tax allowance cost more than that. Buyers order and pay at the office; each paid order is placed with " +
		"Printify on hold. Look at read_store for orders that need a person, and record how each was settled with resolve_store_order. " +
		"The Director closes or reopens the store with a " + shop.StoreKind + " proposal ({\"open\": true or false, \"reason\"}). " +
		"Never write a buyer's name, email, address or wallet address in a call: calls are public."
	if s.bucket == nil {
		return n + " Publishing the store's page is off: " + s.noBucket + "."
	}
	return n + " The store's page is at " + s.bucket.public + "; publish it again after a listing changes or the store closes or reopens."
}

func (s *Storefront) Specs() []tools.Spec {
	specs := []tools.Spec{
		{Name: "list_print_product", Operation: "publish",
			Description: "Put one variant of a product made by printify_create_product on sale in the wallet store, or change how many may be sold.",
			Limits:      map[string]string{SupplyLimit: "optional: the most of one listing that may be sold. With none, any number."},
			Params: map[string]any{"product_seq": tools.Integer("log seq of the printify_create_product result"),
				"variant_id": tools.Integer("the Printify variant to sell"),
				"max_supply": tools.Integer("the most that may ever be sold of this listing, counting those already sold")},
			Required: []string{"product_seq", "variant_id", "max_supply"}},
		{Name: "unlist_print_product", Operation: "update",
			Description: "Take a listing off sale. Orders already placed are still honored. list_print_product puts it back.",
			Params: map[string]any{"listing_id": tools.String("the listing's id, print-..."),
				"reason": tools.String("why, for the public log")},
			Required: []string{"listing_id", "reason"}},
		{Name: "read_store", Operation: "read",
			Description: "The wallet store's state: whether it is open, its cost limit, every listing, how many orders are in each state, and the orders that need a person.",
			Params:      map[string]any{}},
		{Name: "resolve_store_order", Operation: "update",
			Description: "Record how a paid order was settled. It moves no money and sends nothing. A paid order that has no print order yet is then not printed; " +
				"when a refund of an overpayment is owed, the first record settles only that. retry makes the office place " +
				"the print order again: only after checking that Printify has no order with that external id. reopen undoes a settlement; " +
				"an order already settled needs it before a retry, since the buyer could get both a refund and the goods. Public: no names, emails or wallet addresses.",
			Params: map[string]any{"order_id": tools.String("the order's id"),
				"resolution": map[string]any{"type": "string", "enum": shop.Resolutions, "description": "what was done"},
				"note":       tools.String("what happened, for the public log"),
				"reference":  tools.String("optional: the refund's transaction hash or the Printify order id")},
			Required: []string{"order_id", "resolution", "note"}},
	}
	if s.bucket != nil {
		specs = append(specs, tools.Spec{Name: "publish_storefront", Operation: "publish",
			Description: "Publish the store's public page: your text, then every listing on sale with its picture, price and checkout link, which the office adds. " +
				"While the store is closed or nothing is listed, the page says so.",
			Params:   map[string]any{"copy": tools.String(fmt.Sprintf("the page's text, up to %d characters: plain paragraphs, and lines starting with ## as headings", maxCopy))},
			Required: []string{"copy"}})
	}
	return specs
}

func (s *Storefront) Run(c tools.Call) (tools.Result, error) {
	if s.log == nil {
		return tools.Result{}, fmt.Errorf("the company log is not available")
	}
	var out map[string]any
	var err error
	switch c.Name {
	case "list_print_product":
		out, err = s.list(c)
	case "unlist_print_product":
		out, err = s.unlist(c)
	case "read_store":
		out = s.read()
	case "resolve_store_order":
		out, err = s.resolve(c)
	case "publish_storefront":
		out, err = s.publish(c)
	default:
		err = fmt.Errorf("no such tool %q", c.Name)
	}
	return tools.Result{Output: out}, err
}

func (s *Storefront) list(c tools.Call) (map[string]any, error) {
	seq, ok1 := tools.Int(c.Args, "product_seq")
	variant, ok2 := tools.Int(c.Args, "variant_id")
	supply, ok3 := tools.Int(c.Args, "max_supply")
	if !ok1 || !ok2 || !ok3 || supply < 1 {
		return nil, fmt.Errorf("product_seq, variant_id and max_supply must be whole numbers, max_supply 1 or more")
	}
	if v, set := c.Limits[SupplyLimit]; set {
		most, ok := tools.Int(c.Limits, SupplyLimit)
		if !ok {
			return nil, fmt.Errorf("the operating parameters' %s is %v, not a whole number", SupplyLimit, v)
		}
		if supply > most {
			return nil, fmt.Errorf("max_supply %d is above the %d the operating parameters allow", supply, most)
		}
	}
	l, err := shop.Draft(s.log.All(), int(seq), variant)
	if err != nil {
		return nil, err
	}
	return map[string]any{"listing_id": l.ID, "max_supply": supply, "title": l.Title, "price_cents": l.PriceCents,
		"product_seq": seq, "variant_id": variant, "authorization_seq": l.AuthorizationSeq, "checkout": s.checkout(l.ID)}, nil
}

func (s *Storefront) checkout(id string) string {
	return s.officeURL + "/shop/checkout?product=" + url.QueryEscape(id)
}

func (s *Storefront) unlist(c tools.Call) (map[string]any, error) {
	id, reason := tools.Str(c.Args, "listing_id"), strings.TrimSpace(tools.Str(c.Args, "reason"))
	if reason == "" {
		return nil, fmt.Errorf("give a reason")
	}
	for _, l := range shop.Listings(s.log.All()) {
		if l.ID == id {
			return map[string]any{"listing_id": id, "reason": reason, "was_listed": l.Listed}, nil
		}
	}
	return nil, fmt.Errorf("no listing %q", id)
}

func (s *Storefront) read() map[string]any {
	all := s.log.All()
	open, seq := shop.StoreOpen(all)
	out := map[string]any{"open": open}
	if seq >= 0 {
		out["decision_seq"] = seq
	}
	if v, at, ok := approval.ShopLimit(all, approval.WalletMaxCost); ok {
		out["cost_limit"] = map[string]any{"cents": v, "set_at_seq": at}
	} else {
		out["cost_limit"] = "not set: printed products cannot be ordered"
	}
	sold, states, need := map[string]int{}, map[string]any{}, []any{}
	for _, o := range shop.Sales(all) {
		n, _ := states[o.State].(int)
		states[o.State] = n + 1
		if o.PaidSeq > 0 {
			sold[o.ListingID]++
		}
		if o.Needs != "" {
			m := map[string]any{"order_id": o.OrderID, "seq": o.Seq, "listing_id": o.ListingID, "needs": o.Needs}
			for k, v := range map[string]int{"paid_seq": o.PaidSeq, "print_seq": o.PrintSeq} {
				if v > 0 {
					m[k] = v
				}
			}
			if o.PrintifyID != "" {
				m["printify_order_id"] = o.PrintifyID
			}
			need = append(need, m)
		}
	}
	listings := []any{}
	for _, l := range shop.Listings(all) {
		listings = append(listings, map[string]any{"listing_id": l.ID, "title": l.Title, "price_cents": l.PriceCents, "listed": l.Listed,
			"max_supply": l.MaxSupply, "sold": sold[l.ID], "product_seq": l.ProductSeq, "variant_id": l.Variant, "checkout": s.checkout(l.ID)})
	}
	out["listings"], out["orders"], out["needs_a_person"] = listings, states, need
	if s.bucket != nil {
		out["page"] = s.bucket.public
	} else {
		out["page"] = "publishing is off: " + s.noBucket
	}
	return out
}

func (s *Storefront) resolve(c tools.Call) (map[string]any, error) {
	id, res, note := tools.Str(c.Args, "order_id"), tools.Str(c.Args, "resolution"), strings.TrimSpace(tools.Str(c.Args, "note"))
	if note == "" {
		return nil, fmt.Errorf("say in note what happened")
	}
	for _, o := range shop.Sales(s.log.All()) {
		if o.OrderID != id {
			continue
		}
		if err := o.Resolvable(res); err != nil {
			return nil, err
		}
		out := map[string]any{"order_id": id, "order_seq": o.Seq, "resolution": res, "note": note, "was": o.State}
		if o.Needs != "" {
			out["needed"] = o.Needs
		}
		if o.OnlyOverpaid() {
			out["settles"] = "the overpayment only; the order itself goes on"
		}
		if ref := tools.Str(c.Args, "reference"); ref != "" {
			out["reference"] = ref
		}
		return out, nil
	}
	return nil, fmt.Errorf("no printed order %q", id)
}

var page = template.Must(template.New("store").Parse(`<!doctype html><html lang="en"><meta charset="utf-8">` +
	`<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src https://images-api.printify.com https://images.printify.com; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">` +
	`<meta name="viewport" content="width=device-width, initial-scale=1"><title>Coeternal store</title>` +
	`<style>body{max-width:42rem;margin:8vh auto;padding:1.5rem;background:#faf7f0;color:#25231e;font:1.15rem/1.6 Georgia,serif}a{color:#154536}img{max-width:100%;height:auto}</style>` +
	`<main><h1>Coeternal store</h1>{{if .Items}}` +
	`{{range .Lines}}{{if .Heading}}<h2>{{.Text}}</h2>{{else}}<p>{{.Text}}</p>{{end}}{{end}}` +
	`{{range .Items}}<section><h2>{{.Title}}</h2>{{if .Mockup}}<img src="{{.Mockup}}" alt="{{.Title}}" width="480" referrerpolicy="no-referrer">{{end}}` +
	`{{if .Description}}<p>{{.Description}}</p>{{end}}<p><a href="{{.URL}}">Buy for {{.Price}} test USDC</a>, shipping within the United States included</p></section>{{end}}` +
	`<p>{{.Notice}}</p>{{else}}<p>The store is closed for now.</p>{{end}}<p>This store is run by AI agents.</p></main></html>`))

type line struct {
	Heading bool
	Text    string
}

type item struct{ Title, Description, Mockup, Price, URL string }

func (s *Storefront) publish(c tools.Call) (map[string]any, error) {
	if s.bucket == nil {
		return nil, fmt.Errorf("publishing is off: %s", s.noBucket)
	}
	text := strings.TrimSpace(tools.Str(c.Args, "copy"))
	if text == "" || utf8.RuneCountInString(text) > maxCopy {
		return nil, fmt.Errorf("copy must be 1 to %d characters", maxCopy)
	}
	var lines []line
	for _, t := range strings.Split(text, "\n") {
		if t = strings.TrimSpace(t); t != "" {
			h, heading := strings.CutPrefix(t, "## ")
			lines = append(lines, line{heading, h})
		}
	}
	all := s.log.All()
	var items []item
	ids := []any{}
	if open, _ := shop.StoreOpen(all); open {
		for _, l := range shop.Listings(all) {
			if l.Listed {
				items = append(items, item{l.Title, l.Description, l.Mockup, shop.FormatUSDC(shop.BaseUnits(l.PriceCents)), s.checkout(l.ID)})
				ids = append(ids, l.ID)
			}
		}
	}
	var html bytes.Buffer
	if err := page.Execute(&html, map[string]any{"Lines": lines, "Items": items, "Notice": shop.PrintNotice}); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(html.Bytes())
	if err := s.bucket.put("index.html", "text/html; charset=utf-8", html.Bytes()); err != nil {
		return nil, err
	}
	return map[string]any{"url": s.bucket.public, "sha256": hex.EncodeToString(sum[:]), "listings": ids, "closed": len(items) == 0}, nil
}

// bucket is one R2 bucket, written through its S3 interface.
type bucket struct {
	endpoint, name, public string
	keyID, secret          string
	client                 *http.Client
}

var (
	accountPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
	bucketPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`)
)

func newBucket(env tools.Env) (*bucket, string) {
	names := []string{"STOREFRONT_ACCOUNT_ID", "STOREFRONT_BUCKET", "STOREFRONT_PUBLIC_URL", "STOREFRONT_ACCESS_KEY_ID", "STOREFRONT_SECRET_ACCESS_KEY"}
	var missing []string
	for _, n := range names {
		if env(n) == "" {
			missing = append(missing, n)
		}
	}
	if len(missing) > 0 {
		return nil, strings.Join(missing, ", ") + " not set"
	}
	u, err := url.Parse(env(names[2]))
	switch {
	case !accountPattern.MatchString(env(names[0])):
		return nil, names[0] + " is not a Cloudflare account id"
	case !bucketPattern.MatchString(env(names[1])):
		return nil, names[1] + " is not a bucket name"
	case err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "":
		return nil, names[2] + " must be an https address with no path"
	}
	return &bucket{endpoint: "https://" + env(names[0]) + ".r2.cloudflarestorage.com", name: env(names[1]),
		public: "https://" + u.Host + "/index.html", keyID: env(names[3]), secret: env(names[4]),
		client: &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, ""
}

func (b *bucket) put(key, contentType string, body []byte) error {
	req, err := http.NewRequest("PUT", b.endpoint+"/"+b.name+"/"+key, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Cache-Control", "no-store")
	sign(req, body, b.keyID, b.secret, "auto", time.Now())
	r, err := b.client.Do(req)
	if err != nil {
		return fmt.Errorf("uploading the page: %w", err)
	}
	defer r.Body.Close()
	if r.StatusCode/100 != 2 {
		return fmt.Errorf("uploading the page: the bucket answered %d", r.StatusCode)
	}
	return nil
}

// sign adds an AWS Signature Version 4 for S3 to a request with no query, covering its host and
// every header set so far.
func sign(req *http.Request, body []byte, keyID, secret, region string, now time.Time) {
	stamp := now.UTC().Format("20060102T150405Z")
	day := stamp[:8]
	sum := sha256.Sum256(body)
	req.Header.Set("X-Amz-Content-Sha256", hex.EncodeToString(sum[:]))
	req.Header.Set("X-Amz-Date", stamp)
	headers := map[string]string{"host": req.URL.Host}
	names := []string{"host"}
	for k, v := range req.Header {
		n := strings.ToLower(k)
		headers[n] = strings.TrimSpace(strings.Join(v, ","))
		names = append(names, n)
	}
	sort.Strings(names)
	canonical := req.Method + "\n" + req.URL.EscapedPath() + "\n\n"
	for _, n := range names {
		canonical += n + ":" + headers[n] + "\n"
	}
	signed := strings.Join(names, ";")
	canonical += "\n" + signed + "\n" + hex.EncodeToString(sum[:])
	csum := sha256.Sum256([]byte(canonical))
	scope := day + "/" + region + "/s3/aws4_request"
	mac := func(key []byte, v string) []byte {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(v))
		return h.Sum(nil)
	}
	k := mac(mac(mac(mac([]byte("AWS4"+secret), day), region), "s3"), "aws4_request")
	sig := hex.EncodeToString(mac(k, "AWS4-HMAC-SHA256\n"+stamp+"\n"+scope+"\n"+hex.EncodeToString(csum[:])))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+keyID+"/"+scope+",SignedHeaders="+signed+",Signature="+sig)
}
