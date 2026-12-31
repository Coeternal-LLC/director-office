package storefront

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"strings"
	"time"
)

//go:embed style.css
var style string

//go:embed checkout.js
var script string

//go:embed store.html
var markup string

var storePage = template.Must(template.New("store").Funcs(template.FuncMap{
	"picture": picture, "price": price, "label": label,
	"deadline": func(t int64) string { return time.Unix(t, 0).UTC().Format(time.RFC3339) },
}).Parse(markup))

var invalid = errors.New("invalid storefront")

func picture(data []byte) (template.URL, error) {
	if len(data) > 1<<20 {
		return "", invalid
	}
	mime := http.DetectContentType(data)
	if mime != "image/png" && mime != "image/jpeg" {
		return "", invalid
	}
	// The prefix is fixed by byte inspection. No caller-supplied URL or HTML.
	return template.URL("data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(data)), nil
}

func label(o Offer) (string, error) {
	if !slug.MatchString(o.SKU) || !digest.MatchString(o.OfferSHA256) {
		return "", invalid
	}
	switch o.Kind {
	case Print:
		return "Print · US delivery", nil
	case Certificate:
		return "Digital certificate", nil
	}
	return "", invalid
}

func price(o Offer) (string, error) {
	v := fmt.Sprintf("%d.%02d", o.PriceCents/100, o.PriceCents%100)
	switch o.Currency {
	case USD:
		return "US $" + v, nil
	case TestUSDC:
		return v + " test USDC", nil
	}
	return "", invalid
}

type paragraph struct {
	Heading bool
	Text    string
}

type view struct {
	Name, Title, CheckoutOrigin, OfficeOrigin string
	Intro                                     []paragraph
	Closed                                    bool
	Listings                                  []Listing
	Offer                                     *Offer
	Style                                     template.CSS
	Script                                    template.JS
	Hash                                      string
}

// Limit the generated page, including base64 and escaped text, before sending
// any bytes. A template failure must not leave a partial checkout in the browser.
type pageBuffer struct{ bytes.Buffer }

func (b *pageBuffer) Write(p []byte) (int, error) {
	if len(p) > 16<<20-b.Len() {
		return 0, io.ErrShortWrite
	}
	return b.Buffer.Write(p)
}

func render(v view) ([]byte, error) {
	v.Style = template.CSS(style) // embedded, constant source only
	var b pageBuffer
	if err := storePage.Execute(&b, v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Page returns script-free HTML for the approved public origin. Publish only
// through the existing core's scoped release and verification process.
func Page(store Store, catalog Catalog) ([]byte, error) {
	if !validStore(store) {
		return nil, invalid
	}
	v := view{Name: store.Name, Title: "Store", CheckoutOrigin: store.CheckoutOrigin, Closed: !catalog.Open}
	for line := range strings.Lines(catalog.Copy) {
		if line = strings.TrimSpace(line); line != "" {
			text, heading := strings.CutPrefix(line, "## ")
			v.Intro = append(v.Intro, paragraph{heading, text})
		}
	}
	if catalog.Open {
		v.Listings = catalog.Listings
	}
	return render(v)
}

func checkout(store Store, offer *Offer) ([]byte, error) {
	hash := sha256.Sum256([]byte(script))
	v := view{
		Name: store.Name, Title: "Your order", OfficeOrigin: store.OfficeOrigin,
		Script: template.JS(script), // only the same embedded bytes hashed for CSP
		Hash:   base64.StdEncoding.EncodeToString(hash[:]),
	}
	if offer != nil {
		if offer.Terms == "" || (offer.Currency == TestUSDC && store.OfficeOrigin == "") {
			return nil, invalid
		}
		v.Title, v.Offer = "Checkout", offer
	}
	return render(v)
}
