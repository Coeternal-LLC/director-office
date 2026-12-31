package storefront

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

var store = Store{
	Name: "Harbor Editions", PublicOrigin: "https://catalog.test",
	CheckoutOrigin: "https://orders.test", OfficeOrigin: "https://office.test",
}

var (
	revision = strings.Repeat("b", 64)
	token    = strings.Repeat("a", 64)
	buy      = "/buy/red_1/" + revision
	customer = `{"email":"buyer@example.test","address_to":{"first_name":"Alex","last_name":"Test","address1":"1 Example Road","address2":"","country":"US","region":"CA","city":"Example","zip":"90210"}}`
)

func item() Offer {
	return Offer{
		SKU: "red_1", OfferSHA256: revision, Title: `Ink & linen <script>`, Description: `A "print" from the harbor.`,
		Kind: Print, PriceCents: 1250, Currency: USD, Picture: []byte("\x89PNG\r\n\x1a\n"),
		Terms: "These terms come from the core.\nTotal includes delivery.",
	}
}

func order(who string) string {
	return `{"sku":"red_1","offer_sha256":"` + revision + `","token":"` + token + `","agreed":true,"customer":` + who + `}`
}

type fixture struct {
	offer                              Offer
	closed                             bool
	places, statuses, offers, catalogs int
	got                                OrderRequest
}

var refused = errors.New("sensitive core error: " + token)

func (f *fixture) Catalog(context.Context) (Catalog, error) {
	f.catalogs++
	return Catalog{Open: !f.closed, Listings: []Listing{{f.offer, true}}}, nil
}

func (f *fixture) Offer(_ context.Context, sku, hash string) (Offer, error) {
	f.offers++
	if f.closed || sku != "red_1" || hash != revision {
		return Offer{}, refused
	}
	return f.offer, nil
}

func result() Result {
	return Result{Status: "received", Signature: "fixture", Receipt: Receipt{
		OrderID: "fixture-order", Title: item().Title, PriceCents: 1250, Currency: USD,
		Terms: item().Terms, OfferSHA256: revision,
	}}
}

func (f *fixture) Place(_ context.Context, q OrderRequest) (Result, error) {
	f.places++
	f.got = q
	if q.Token != token || q.OfferSHA256 != revision {
		return Result{}, refused
	}
	return result(), nil
}

func (f *fixture) Status(_ context.Context, key string) (Result, error) {
	f.statuses++
	if key != token {
		return Result{}, refused
	}
	return result(), nil
}

func run(t *testing.T, f Core, method, target, body string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	h, err := New(store, f)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	if method == "POST" {
		r.Header.Set("Content-Type", "application/json")
	}
	for _, change := range edit {
		change(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	for name, want := range map[string]string{
		"Cache-Control": "private, no-store", "Referrer-Policy": "no-referrer",
		"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Content-Security-Policy": "frame-ancestors 'none'",
	} {
		if w.Header().Get(name) != want {
			t.Errorf("%s missing", name)
		}
	}
	return w
}

func TestPublicCatalog(t *testing.T) {
	other := item()
	other.SKU = "folio"
	other.Kind, other.Currency = Certificate, TestUSDC
	other.PriceCents = 503
	other.Picture = []byte{255, 216, 255, 2}
	c := Catalog{Copy: "## Today at the harbor\n\n <img src=untrusted>", Open: true, Listings: []Listing{{item(), true}, {other, false}}}
	b, err := Page(store, c)
	if err != nil {
		t.Fatal(err)
	}
	markup := html.UnescapeString(string(b))
	for _, s := range []string{
		"<h1>Today at the harbor</h1>", "Harbor Editions", "Sold by Coeternal Spirit LLC",
		"data:image/png;base64,", "data:image/jpeg;base64,", "US $12.50", "5.03 test USDC", "Sold out",
		store.CheckoutOrigin + buy, "script-src 'none'",
	} {
		if !strings.Contains(markup, s) {
			t.Errorf("missing %s", s)
		}
	}
	for _, s := range []string{"<script", "<img src=untrusted", "/buy/folio", "These terms", "checkout.js", "<form", "ZgotmplZ"} {
		if strings.Contains(string(b), s) {
			t.Errorf("unexpected %q", s)
		}
	}
	for _, tc := range []struct {
		open bool
		want string
	}{{false, "Closed for new orders"}, {true, "No listings today"}} {
		if tc.open {
			c.Listings = nil
		}
		c.Open = tc.open
		b, err := Page(store, c)
		if err != nil || !strings.Contains(string(b), tc.want) || strings.Contains(string(b), "/buy/") {
			t.Errorf("bad unavailable catalog: %v", err)
		}
	}
}

func TestCheckoutAndPrivateStatus(t *testing.T) {
	f := &fixture{offer: item()}
	if w := run(t, f, "GET", store.PublicOrigin+"/", ""); w.Code != 200 || !strings.Contains(w.Body.String(), store.CheckoutOrigin+buy) {
		t.Fatal("catalog route")
	}
	page := run(t, f, "GET", store.CheckoutOrigin+buy, "")
	body := page.Body.String()
	if page.Code != 200 || !strings.Contains(body, "US shipping address") || !strings.Contains(body, item().Terms) ||
		!strings.Contains(body, `data-offer="`+revision+`"`) || strings.Contains(body, token) || strings.Count(body, "<script>") != 1 {
		t.Fatal("unexpected private checkout")
	}
	_, tail, _ := strings.Cut(body, "<script>")
	js, _, _ := strings.Cut(tail, "</script>")
	hash := sha256.Sum256([]byte(js))
	if js != script || !strings.Contains(html.UnescapeString(body), "script-src 'sha256-"+base64.StdEncoding.EncodeToString(hash[:])+"'") {
		t.Fatal("script hash did not match embedded bytes")
	}
	w := run(t, f, "POST", store.CheckoutOrigin+"/orders", order(customer), func(r *http.Request) { r.Header.Set("Origin", store.CheckoutOrigin) })
	expected, err := jcs.Marshal(result())
	if err != nil || w.Code != 200 || w.Header().Get("Content-Type") != "application/json" || w.Body.String() != string(expected) {
		t.Fatal("unexpected receipt", err)
	}
	if f.got.Customer.Address == nil || f.got.Customer.Address.FirstName != "Alex" || *f.got.Customer.Email != "buyer@example.test" || f.got.Token != token || f.places != 1 {
		t.Fatal("incorrect order projection")
	}
	f.closed = true
	if run(t, f, "GET", store.CheckoutOrigin+buy, "").Code != 404 {
		t.Fatal("closed checkout available")
	}
	orderPage := run(t, f, "GET", store.CheckoutOrigin+"/order", "")
	if orderPage.Code != 200 || !strings.Contains(orderPage.Body.String(), "location.hash") || strings.Contains(orderPage.Body.String(), token) {
		t.Fatal("status page")
	}
	status := run(t, f, "POST", store.CheckoutOrigin+"/status", `{"token":"`+token+`"}`)
	if status.Code != 200 || status.Body.String() != string(expected) || f.statuses != 1 || f.places != 1 {
		t.Fatal("status unavailable on closure")
	}
	if run(t, f, "POST", store.CheckoutOrigin+"/orders", order(customer)).Code != 200 || f.places != 2 || f.offers != 2 {
		t.Fatal("retry must go directly to core")
	}
}

func TestTestCertificate(t *testing.T) {
	f := &fixture{offer: item()}
	f.offer.Currency, f.offer.Kind = TestUSDC, Certificate
	w := run(t, f, "GET", store.CheckoutOrigin+buy, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Private inscription") || !strings.Contains(w.Body.String(), store.OfficeOrigin) || strings.Contains(w.Body.String(), "US shipping address") {
		t.Fatal("test inscription disclosure")
	}
	reply := run(t, f, "POST", store.CheckoutOrigin+"/orders", order(`{"inscription":"for a friend"}`))
	var receipt Result
	if reply.Code != 200 || json.Unmarshal(reply.Body.Bytes(), &receipt) != nil || f.got.Customer.Inscription == nil || *f.got.Customer.Inscription != "for a friend" {
		t.Fatal("certificate request")
	}
}

func TestDenyBeforeCallingCore(t *testing.T) {
	base := store.CheckoutOrigin
	add := func(name, value string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Add(name, value) }
	}
	f := &fixture{offer: item()}
	valid := order(customer)
	for _, tc := range []struct {
		target, body string
		edit         []func(*http.Request)
	}{
		{store.PublicOrigin + "/orders", valid, nil},
		{base + "/orders?retry", valid, nil},
		{base + "/%6Frders", valid, nil},
		{base + "/orders", valid, []func(*http.Request){add("Origin", "https://foreign.test")}},
		{base + "/orders", valid, []func(*http.Request){add("Origin", base), add("Origin", base)}},
		{base + "/orders", valid, []func(*http.Request){add("Content-Type", "application/json")}},
		{base + "/orders", valid, []func(*http.Request){add("Content-Encoding", "identity")}},
		{base + "/orders", valid + strings.Repeat(" ", 16384), nil},
		{base + "/orders", strings.Replace(valid, `"agreed":true`, `"agreed":false`, 1), nil},
		{base + "/orders", strings.Replace(valid, `"sku"`, `"SKU"`, 1), nil},
		{base + "/orders", strings.Replace(valid, `"sku"`, `"sku":"red_1","sku"`, 1), nil},
		{base + "/orders", strings.Replace(valid, `"zip"`, `"extra":1,"zip"`, 1), nil},
		{base + "/orders", order(`{"inscription":"x","email":"e"}`), nil},
		{base + "/orders", order(`{"inscription":null}`), nil},
		{base + "/orders", order(`{"inscription":"` + "\xff" + `"}`), nil},
		{base + "/status", `{"token":"` + token + `","other":true}`, nil},
		{base + "/status", `{"token":"` + token + `"}{}`, nil},
	} {
		w := run(t, f, "POST", tc.target, tc.body, tc.edit...)
		if w.Code != 404 || strings.Contains(w.Body.String(), token) {
			t.Errorf("unsafe request accepted at %s", tc.target)
		}
	}
	for _, target := range []string{store.PublicOrigin + buy, base + "/", base + "/order?token=bad", base + "/buy/%72ed_1/" + revision, base + "/buy/red_1/" + strings.ToUpper(revision), base + "/buy/../" + revision} {
		if run(t, f, "GET", target, "").Code != 404 {
			t.Errorf("unsafe URL accepted %s", target)
		}
	}
	if f.places+f.statuses+f.offers+f.catalogs != 0 {
		t.Fatal("rejected input reached core")
	}
}

func TestFailClosedOnMalformedProjection(t *testing.T) {
	f := &fixture{offer: item()}
	s := store
	s.CheckoutOrigin = s.PublicOrigin
	if _, err := New(s, f); err == nil {
		t.Error("same-origin checkout")
	}
	f.offer.OfferSHA256 = token
	if run(t, f, "GET", store.CheckoutOrigin+buy, "").Code != 404 {
		t.Fatal("different revision")
	}
	f.offer = item()
	f.offer.Picture = []byte("<svg/>")
	if run(t, f, "GET", store.CheckoutOrigin+buy, "").Code != 404 {
		t.Fatal("active image")
	}
	w := run(t, f, "POST", store.CheckoutOrigin+"/status", `{"token":"`+revision+`"}`)
	if w.Code != 404 || strings.Contains(w.Body.String(), token) {
		t.Fatal("leaked private core error")
	}
}

func TestPreserveCustomerUnicode(t *testing.T) {
	for _, tc := range []struct{ escaped, want string }{
		{`\ud800`, ""}, {`\uDC00`, ""}, {`\ud800\u0042`, ""},
		{`\uD83D\uDC26`, "🐦"}, {`\\ud800`, `\ud800`}, {`\ufffd`, "�"},
	} {
		var q OrderRequest
		valid := decode([]byte(order(`{"inscription":"`+tc.escaped+`"}`)), &q)
		if valid != (tc.want != "") || valid && *q.Customer.Inscription != tc.want {
			t.Errorf("unexpected Unicode result for %s", tc.escaped)
		}
	}
}
