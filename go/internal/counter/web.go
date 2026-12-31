// Package counter presents one core-approved public form. It cannot issue
// business invoices or choose a processor, merchant, price or recipient.
package counter

import (
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

type Kind string

const (
	Agreement Kind = "agreement"
	Support   Kind = "support"
	Print     Kind = "print"
)

// Form is the public projection of a pinned form verified by the core.
type Form struct {
	Origin, Principal, OfferID string
	Title, Terms, SHA256       string
	Kind                       Kind
	AmountCents                uint64
	TestMode                   bool
}

// Core is bound to the same form and public channel as this handler. Fresh
// checks that the form is current and still offered. Accept must check again,
// validate the buyer and pin, serialize retries and return only the buyer's
// signed copy and current stage. Every call may race a withdrawal or retry.
type Core interface {
	Fresh(ctx context.Context, formSHA256 string) error
	Accept(context.Context, Acceptance) (Result, error)
}

// Acceptance is private. Request identifies retries and verifies the copy.
type Acceptance struct {
	Name, Request, FormSHA256 string
	Agreed                    bool
}

type Stage string

const (
	Open   Stage = "open"
	Agreed Stage = "agreed"
	Paid   Stage = "paid"
)

type Result struct {
	Stage    Stage
	Link     string          // validated hosted checkout URL, only when open
	Contract json.RawMessage // exact signed contract object from the core
}

type handler struct {
	form   Form
	button string
	core   Core
}

var (
	digest  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	offerID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
)

func validDigest(s string) bool {
	return digest.MatchString(s) && strings.Trim(s, "0") != ""
}

// The form is verified by the core. Reject an inconsistent display
// projection before asking a buyer to agree or follow a payment link.
func publicForm(f Form) bool {
	principal := "Spirit"
	if f.Kind == Print {
		principal = "Word"
	}
	return f.Principal == principal && offerID.MatchString(f.OfferID) && validDigest(f.SHA256) &&
		(f.Kind == Agreement && f.AmountCents == 0 || f.Kind != Agreement && f.AmountCents >= 50 && f.AmountCents <= 99_999_999) &&
		utf8.ValidString(f.Title) && strings.TrimSpace(f.Title) != "" && len(f.Title) <= 140 && strings.IndexFunc(f.Title, unicode.IsControl) < 0 &&
		utf8.ValidString(f.Terms) && strings.TrimSpace(f.Terms) != "" && len(f.Terms) <= 16000 && strings.IndexFunc(f.Terms, func(r rune) bool { return r != '\n' && unicode.IsControl(r) }) < 0
}

// New returns a handler for the form's dedicated HTTPS origin. The trusted
// reverse proxy must preserve Host. Private offer kinds cannot be mounted.
func New(form Form, core Core) (http.Handler, error) {
	u, err := url.Parse(form.Origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || form.Origin != "https://"+u.Host ||
		u.Host != strings.ToLower(u.Host) || strings.HasSuffix(u.Host, ":") || u.Port() == "443" ||
		net.ParseIP(u.Hostname()) != nil || !publicForm(form) || core == nil {
		return nil, errors.New("missing public counter configuration")
	}
	h := handler{form: form, core: core}
	switch form.Kind {
	case Agreement:
		h.button = "Accept and get my copy"
	case Support:
		h.button = "Continue to one-time payment"
	case Print:
		h.button = "Continue to checkout"
	default:
		return nil, errors.New("public offers only")
	}
	return h, nil
}

//go:embed counter.html
var markup string

var page = template.Must(template.New("counter").Parse(markup))

type view struct {
	Form
	Screen, Button, Price, Request string
	Copy, Link                     string
	Stage                          Stage
}

func (h handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	header := w.Header()
	header.Set("Content-Type", "text/html; charset=utf-8")
	header.Set("Cache-Control", "no-store")
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")

	var out bytes.Buffer
	v := h.handle(r)
	if v.Screen == "" || page.Execute(&out, v) != nil {
		out.Reset()
		_ = page.Execute(&out, view{Form: h.form})
		w.WriteHeader(http.StatusConflict)
	}
	_, _ = w.Write(out.Bytes())
}

func (h handler) handle(r *http.Request) view {
	if "https://"+r.Host != h.form.Origin || len(r.Header.Values("Host")) != 0 || r.URL.Path != r.URL.RequestURI() {
		return view{}
	}
	v := view{Form: h.form}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/":
		if h.core.Fresh(r.Context(), h.form.SHA256) != nil {
			return view{}
		}
		var nonce [32]byte
		rand.Read(nonce[:])
		v.Request = hex.EncodeToString(nonce[:])
		v.Screen, v.Button = "form", h.button
		if n := h.form.AmountCents; n > 0 {
			v.Price = fmt.Sprintf("USD %d.%02d", n/100, n%100)
		}
	case r.Method == http.MethodGet && r.URL.Path == "/return":
		v.Screen = "return"
	case r.Method == http.MethodPost && r.URL.Path == "/accept":
		a, ok := submission(r, h.form)
		if !ok {
			return view{}
		}
		result, err := h.core.Accept(r.Context(), a)
		if err != nil {
			return view{}
		}
		contract, err := jcs.Decode(result.Contract)
		if _, ok := contract.(map[string]any); err != nil || !ok {
			return view{}
		}
		record, err := jcs.Encode(map[string]any{
			"contract": contract, "name": a.Name, "secret": a.Request,
		})
		if err != nil {
			return view{}
		}
		v.Screen, v.Copy, v.Stage = "copy", string(record), result.Stage
		if result.Stage == Open && checkoutURL(result.Link) {
			v.Link = result.Link
		}
	}
	return v
}

// Only public hosted checkout links can be displayed. An unexpected or
// absent destination leaves the customer with a copy and instructions to ask.
func checkoutURL(link string) bool {
	u, err := url.Parse(link)
	return err == nil && u.Scheme == "https" && u.Host == "checkout.stripe.com" && u.User == nil
}

func submission(r *http.Request, f Form) (Acceptance, bool) {
	origins, types := r.Header.Values("Origin"), r.Header.Values("Content-Type")
	if len(origins) != 1 || origins[0] != f.Origin || len(types) != 1 ||
		types[0] != "application/x-www-form-urlencoded" || len(r.Header.Values("Content-Encoding")) != 0 {
		return Acceptance{}, false
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4097))
	defer clear(raw)
	if err != nil || len(raw) > 4096 {
		return Acceptance{}, false
	}
	// Parse only the POST body. FormValue would merge query and form inputs.
	data, err := url.ParseQuery(string(raw))
	if err != nil || len(data) != 4 {
		return Acceptance{}, false
	}
	for _, field := range []string{"agree", "form", "request", "name"} {
		if len(data[field]) != 1 || !utf8.ValidString(data.Get(field)) {
			return Acceptance{}, false
		}
	}
	if data.Get("agree") != "yes" || data.Get("form") != f.SHA256 || !validDigest(data.Get("request")) {
		return Acceptance{}, false
	}
	return Acceptance{
		Name: data.Get("name"), FormSHA256: f.SHA256,
		Request: data.Get("request"), Agreed: true,
	}, true
}
