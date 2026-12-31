package counter

import (
	"context"
	"encoding/json"
	"errors"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

var (
	pin      = strings.Repeat("b", 64)
	secret   = strings.Repeat("a", 64)
	contract = json.RawMessage(`{"receipt":{"settlement":"not_proven"},"signature":"fixture","offer":{"terms":"</textarea><script>"}}`)
	refusal  = errors.New("private reason " + secret)
)

func form() Form {
	return Form{
		Origin: "https://counter.test", Principal: "Spirit", OfferID: "demo", Title: "Harbor <script>",
		Terms: "Keep this private.\nUse <one> copy.", SHA256: pin, Kind: Agreement,
	}
}

type desk struct {
	closed       bool
	fresh, calls int
	got          Acceptance
	result       Result
}

func (d *desk) Fresh(_ context.Context, formSHA256 string) error {
	d.fresh++
	if d.closed || formSHA256 != pin {
		return refusal
	}
	return nil
}

func (d *desk) Accept(_ context.Context, a Acceptance) (Result, error) {
	d.calls++
	d.got = a
	if d.closed {
		return Result{}, refusal
	}
	return d.result, nil
}

func run(t *testing.T, h http.Handler, method, path, body string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, form().Origin+path, strings.NewReader(body))
	if method == "POST" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", form().Origin)
	}
	for _, change := range edit {
		change(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" ||
		w.Header().Get("X-Content-Type-Options") != "nosniff" ||
		!strings.Contains(w.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'; form-action 'self'") {
		t.Error("missing private response headers")
	}
	if strings.Contains(w.Body.String(), "<script>") {
		t.Fatal("unescaped HTML")
	}
	return w
}

func submissionBody(key string) string {
	return url.Values{"request": {key}, "form": {pin}, "agree": {"yes"}, "name": {"<script>"}}.Encode()
}

func TestFormAndSignedCopy(t *testing.T) {
	d := &desk{result: Result{Stage: Agreed, Contract: contract}}
	h, err := New(form(), d)
	if err != nil {
		t.Fatal(err)
	}
	var key string
	for range 2 {
		w := run(t, h, "GET", "/", "")
		body := w.Body.String()
		match := regexp.MustCompile(`name="request" type="hidden" value="([0-9a-f]{64})"`).FindStringSubmatch(body)
		if w.Code != 200 || len(match) != 2 || key == match[1] || !strings.Contains(body, pin) ||
			!strings.Contains(body, "Use &lt;one&gt; copy.") || !strings.Contains(body, "Accept and get my copy") ||
			strings.Contains(body, "USD") || strings.Contains(body, "Test mode") {
			t.Fatal("invalid form or static request secret")
		}
		key = match[1]
	}
	w := run(t, h, "POST", "/accept", submissionBody(key))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Your signed copy") ||
		!strings.Contains(w.Body.String(), "Both the terms") || strings.Contains(w.Body.String(), "Payment received.") {
		t.Fatal("wrong stage")
	}
	if d.got != (Acceptance{Name: "<script>", Request: key, FormSHA256: pin, Agreed: true}) || d.calls != 1 || d.fresh != 2 {
		t.Fatal("wrong acceptance projected to core")
	}
	body, _, _ := strings.Cut(w.Body.String(), "</textarea>")
	_, copy, _ := strings.Cut(body, "<textarea readonly>")
	expected, err := jcs.Marshal(map[string]any{"name": "<script>", "secret": key, "contract": contract})
	if err != nil || html.UnescapeString(copy) != string(expected) {
		t.Fatal("signed copy mutated")
	}
}

func TestPublicChannelsAndStages(t *testing.T) {
	for _, kind := range []Kind{"invoice", "seat_test", ""} {
		f := form()
		f.Kind = kind
		if _, err := New(f, &desk{}); err == nil {
			t.Fatal("private channel mounted", kind)
		}
	}
	for _, kind := range []Kind{Support, Print} {
		f := form()
		f.Kind, f.TestMode, f.AmountCents = kind, true, 305
		if kind == Print {
			f.Principal = "Word"
		}
		d := &desk{}
		h, err := New(f, d)
		if err != nil {
			t.Fatal(err)
		}
		w := run(t, h, "GET", "/", "")
		if w.Code != 200 || !strings.Contains(w.Body.String(), "Test mode") || !strings.Contains(w.Body.String(), "USD 3.05") ||
			strings.Contains(w.Body.String(), "US shipping") != (kind == Print) ||
			strings.Contains(w.Body.String(), "one-time payment") != (kind == Support) {
			t.Fatal("incorrect offer presentation", kind)
		}
		const good = "https://checkout.stripe.com/c/pay/fixture"
		for _, tc := range []struct {
			stage      Stage
			link, want string
		}{
			{Open, good, "Open secure checkout"},
			{Open, "https://checkout.stripe.com@other.test/", "Do not repeat payment."},
			{Open, "javascript:alert(1)", "Do not repeat payment."},
			{Paid, good, "Payment received."},
			{"disputed", good, "Do not repeat payment."},
			{"refunded", good, "Do not repeat payment."},
			{"reserved", good, "Do not repeat payment."},
		} {
			d.result = Result{Stage: tc.stage, Link: tc.link, Contract: contract}
			w := run(t, h, "POST", "/accept", submissionBody(secret))
			out := w.Body.String()
			if w.Code != 200 || !strings.Contains(out, tc.want) ||
				strings.Contains(out, `href="`) != (tc.link == good && tc.stage == Open) ||
				strings.Contains(out, "@other.test") || strings.Contains(out, "javascript:") {
				t.Error("unexpected checkout guidance", tc.stage)
			}
		}
	}
}

func TestStrictAssentAndPrivateFailure(t *testing.T) {
	d := &desk{}
	h, err := New(form(), d)
	if err != nil {
		t.Fatal(err)
	}
	valid := submissionBody(secret)
	for _, body := range []string{
		valid + "&name=B", valid + "&agree=yes", valid + "&role=admin",
		valid + strings.Repeat("x", 4096), strings.Replace(valid, "yes", "no", 1),
		strings.Replace(valid, pin, secret, 1), strings.Replace(valid, secret, "bad", 1),
		strings.Replace(valid, "name=", "buyer=", 1), strings.Replace(valid, "name=", "name=%FF", 1),
	} {
		if w := run(t, h, "POST", "/accept", body); w.Code != 409 || strings.Contains(w.Body.String(), secret) {
			t.Fatal("bad form accepted")
		}
	}
	for _, edit := range []func(*http.Request){
		func(r *http.Request) { r.Header.Del("Origin") },
		func(r *http.Request) { r.Header.Set("Origin", "https://other.test") },
		func(r *http.Request) { r.Header.Add("Origin", form().Origin) },
		func(r *http.Request) { r.Header.Add("Content-Type", "application/x-www-form-urlencoded") },
		func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") },
		func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") },
		func(r *http.Request) { r.Host = "other.test" },
	} {
		if w := run(t, h, "POST", "/accept", valid, edit); w.Code != 409 {
			t.Fatal("bad metadata accepted")
		}
	}
	for _, path := range []string{"/accept?agree=yes", "/accept/", "/%61ccept", "/return"} {
		if run(t, h, "POST", path, valid).Code != 409 {
			t.Error("bad target accepted")
		}
	}
	if d.calls != 0 || d.fresh != 0 {
		t.Fatal("invalid form reached core")
	}
	d.closed = true
	if run(t, h, "GET", "/", "").Code != 409 {
		t.Fatal("withdrawn form served")
	}
	w := run(t, h, "POST", "/accept", valid)
	if d.calls != 1 || w.Code != 409 || strings.Contains(w.Body.String(), secret) {
		t.Fatal("withdrawn form accepted or details leaked")
	}
	back := run(t, h, "GET", "/return", "")
	if back.Code != 200 || !strings.Contains(back.Body.String(), "cannot confirm payment") || d.calls != 1 {
		t.Fatal("return claimed payment")
	}
}
