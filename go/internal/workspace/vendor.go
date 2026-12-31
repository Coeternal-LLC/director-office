package workspace

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/action"
)

// The authenticated receipt can be carried to another Office job after a
// restart. Its plaintext is never sent to the renderer or the journal.
type vendor struct {
	siteHTTP
	flow
}
type flow struct {
	origin
	User     string            `json:"user"`
	Session  string            `json:"sealed_session,omitempty"`
	Secret   string            `json:"sealed_secret,omitempty"`
	Password string            `json:"password_ref,omitempty"`
	Form     string            `json:"form,omitempty"`
	Button   string            `json:"button,omitempty"`
	Submit   string            `json:"submit,omitempty"`
	Identity string            `json:"identity,omitempty"`
	Fields   map[string]string `json:"fields,omitempty"`
	Scope    string            `json:"scope,omitempty"`
	Offer    *terms            `json:"offer,omitempty"`
	Mail     *challenge        `json:"mail,omitempty"`
	Card     *card             `json:"card,omitempty"`
}
type terms struct {
	Element   string `json:"element"`
	Text      string `json:"text"`
	Agent     bool   `json:"vendor_accepts_agent"`
	Authority string `json:"signing_authority_sha256"`
	Ceiling   string `json:"ceiling_sha256"`
	Form      string `json:"vendor_form_sha256"`
	Base      int64  `json:"amount_cents"`
	Usage     int64  `json:"maximum_usage_cents"`
	Renewal   int64  `json:"all_renewals_cents"`
}

func (x *terms) valid(maximum int64) bool {
	return x != nil && x.Agent && opaque.MatchString(x.Element) && x.Text != "" && len(x.Text) <= 16384 && digest.MatchString(x.Authority) && digest.MatchString(x.Ceiling) && digest.MatchString(x.Form) && x.Base >= 0 && x.Base <= maximum && x.Usage >= 0 && x.Usage <= maximum && x.Renewal >= 0 && x.Renewal <= maximum && x.Base+x.Usage+x.Renewal == maximum
}
func (v vendor) box(kind string) (cipher.AEAD, []byte) {
	k, _ := hex.DecodeString(v.secret)
	defer clear(k)
	block, _ := aes.NewCipher(k)
	aead, _ := cipher.NewGCMWithRandomNonce(block)
	return aead, args([]string{"spirit-vendor-v1", v.Account, v.siteHTTP.base(), v.User, kind})
}
func (v vendor) seal(kind, value string, until int64) string {
	box, aad := v.box(kind)
	b := box.Seal(nil, nil, args(object{"value": value, "until": until}), aad)
	return base64.RawURLEncoding.EncodeToString(b)
}
func (v vendor) open(kind, sealed string) string {
	b, e := base64.RawURLEncoding.DecodeString(sealed)
	if e != nil {
		return ""
	}
	box, aad := v.box(kind)
	raw, e := box.Open(nil, nil, b, aad)
	if e != nil {
		return ""
	}
	defer clear(raw)
	var t struct {
		Value string `json:"value"`
		Until int64  `json:"until"`
	}
	if parse(raw, &t) != nil || time.Now().Unix() >= t.Until {
		return ""
	}
	return t.Value
}

var credentialField = regexp.MustCompile("(?i)(password|credential|token|account|assent|accept|scope|otp|cvv|card|pan|payment|nonce|recovery|secret|signature)")

func vendorPlan(j job, p action.Plan, w *broker) (action.Plan, execute, error) {
	var f flow
	cap := map[string]string{
		"login": "6.2", "session": "6.2", "logout": "6.2",
		"request-code": "5.3", "login-code": "5.3", "login-link": "5.3",
		"submit": "6.3", "create-account": "6.5", "create-key": "6.5", "check-key": "6.5", "revoke-key": "6.5",
		"accept": "6.6", "observe-account": "6.7",
		"issue-card": "3.5", "checkout": "3.5", "card-status": "3.5", "close-card": "3.5",
	}
	op := j.Operation
	p.Capability = cap[op]
	if p.Capability == "" || !digest.MatchString(w.Secrets[j.Credential]) || parse(j.Args, &f) != nil || !f.ok() || len(f.User) == 0 || len(f.User) > 128 || strings.ContainsAny(f.User, "\r\n ") {
		return p, nil, invalid
	}
	needTerms := op == "create-account" || op == "accept" || op == "checkout"
	if needTerms && !f.Offer.valid(j.Maximum) || !needTerms && (f.Offer != nil || j.Maximum != 0) {
		return p, nil, invalid
	}
	wantsMail := op == "login-code" || op == "login-link"
	if wantsMail != (f.Mail != nil) || (f.Card != nil) != (p.Capability == "3.5") {
		return p, nil, invalid
	}
	if f.Mail != nil {
		if !f.Mail.valid() || !w.pin(p, "mail", f.Mail.Token) {
			return p, nil, invalid
		}
		p.Key = hash("challenge/" + f.Mail.Sealed)
	}
	if f.Card != nil {
		if !f.Card.valid(j, f) || !w.pin(p, "issuer", f.Card.Token) {
			return p, nil, invalid
		}
		if op == "checkout" || op == "issue-card" {
			p.Key = fingerprint([]string{op, f.Card.Merchant, f.Card.Invoice})
		}
	}
	if op == "login" {
		if (f.Secret == "") == (f.Password == "") || f.Password != "" && !w.pin(p, "login", f.Password) {
			return p, nil, invalid
		}
	} else if f.Password != "" {
		return p, nil, invalid
	}
	keyAction := op == "create-key" || op == "check-key" || op == "revoke-key"
	if op != "login" && op != "check-key" && op != "revoke-key" && f.Secret != "" || keyAction != (f.Scope != "") || keyAction && f.Scope != "catalog.read" && f.Scope != "inventory.read" && f.Scope != "products.read" {
		return p, nil, invalid
	}
	if op == "observe-account" {
		if !sitePath(f.Form) || !opaque.MatchString(f.Identity) || f.Button != "" || f.Submit != "" {
			return p, nil, invalid
		}
	}
	noForm := op == "session" || op == "logout" || op == "check-key" || op == "revoke-key" || op == "login-link" || op == "card-status" || op == "close-card" || op == "issue-card"
	if noForm && op != "login-link" && f.Submit != "" || !noForm && op != "observe-account" && (!sitePath(f.Form) || !sitePath(f.Submit) || !opaque.MatchString(f.Button)) || noForm && (f.Form != "" || f.Button != "") || op == "login-link" && !sitePath(f.Submit) {
		return p, nil, invalid
	}
	if op == "submit" {
		if len(f.Fields) < 1 || len(f.Fields) > 16 {
			return p, nil, invalid
		}
		for k, v := range f.Fields {
			if !opaque.MatchString(k) || credentialField.MatchString(k) || len(v) > 2000 || strings.ContainsAny(v, "\r\n") {
				return p, nil, invalid
			}
		}
	} else if len(f.Fields) > 0 {
		return p, nil, invalid
	}
	auth := op == "submit" || op == "session" || op == "logout" || op == "accept" || op == "checkout" || op == "create-key" || op == "observe-account"
	if auth != (f.Session != "") || auth && !noForm && !opaque.MatchString(f.Identity) {
		return p, nil, invalid
	}
	switch op {
	case "submit":
		p.Key = fingerprint([]any{op, f.Host, f.User, f.Submit, f.Fields})
	case "login", "request-code":
		p.Key = fingerprint([]string{op, f.Host, f.User, f.Submit})
	case "close-card":
		p.Key = fingerprint([]string{op, f.Card.Instrument})
	case "logout":
		p.Key = fingerprint([]string{op, f.Host, f.Session})
	case "create-account":
		p.Key = fingerprint([]string{op, f.Host, f.User})
	case "accept":
		p.Key = fingerprint([]string{op, f.Host, f.User, hash(f.Offer.Text)})
	case "create-key":
		p.Key = fingerprint([]string{op, f.Host, f.User, f.Scope})
	case "check-key", "revoke-key":
		p.Key = fingerprint([]string{op, f.Host, f.Secret})
		if f.Secret == "" {
			return p, nil, invalid
		}
	}
	return p, func(s *session) (any, error) {
		v := vendor{siteHTTP{s, f.origin}, f}
		return v.execute()
	}, nil
}
func (w *broker) pin(p action.Plan, kind, name string) bool {
	value := w.Secrets[name]
	if !label.MatchString(name) || len(value) < 16 || len(value) > 4096 || value == w.Secrets[obj(p.Payload)["job"].(job).Credential] || strings.ContainsAny(value, "\r\n") {
		return false
	}
	obj(p.Payload)[kind+"_credential_sha256"] = hash(value)
	return true
}

func (v vendor) probe(token string, key bool) bool {
	path := "/identity"
	if key {
		path = "/keys/check"
	}
	r, e := v.exchange("GET", path, token, "", nil)
	x := r.object()
	if e != nil || r.status != 200 || len(r.headers.Values("Set-Cookie")) != 0 || x["account"] != v.User {
		return false
	}
	if key {
		return x["scope"] == v.Scope && x["active"] == true
	}
	return x["authenticated"] == true
}
func (v vendor) execute() (any, error) {
	op := v.Operation
	if op == "card-status" || op == "close-card" || op == "issue-card" {
		return v.observeCard()
	}
	key := op == "check-key" || op == "revoke-key"
	auth := ""
	if v.Session != "" || key {
		auth = v.open("session", v.Session)
		if key {
			auth = v.open("key:"+v.Scope, v.Secret)
		}
		if auth == "" {
			return nil, uncertain
		}
		if op == "logout" || op == "revoke-key" {
			path, probe := "/logout", "/identity"
			if key {
				path, probe = "/keys/revoke", "/keys/check"
			}
			r, e := v.exchange("POST", path, auth, "", nil)
			if e != nil || r.status != 200 && r.status != 204 {
				return nil, uncertain
			}
			r, e = v.exchange("GET", probe, auth, "", nil)
			if e != nil || r.status != 401 || len(r.headers.Values("Set-Cookie")) != 0 {
				return nil, uncertain
			}
			return object{"revoked": true, "id": v.id}, nil
		}
		if !v.probe(auth, key) {
			return nil, uncertain
		}
		if key || op == "session" {
			return object{"id": v.id, "identity_verified": true}, nil
		}
	}
	fields := map[string]string{}
	password := ""
	switch op {
	case "login":
		password = v.Secrets[v.Password]
		if v.Secret != "" {
			password = v.open("password", v.Secret)
		}
		if password == "" {
			return nil, uncertain
		}
		fields["account"] = v.User
		fields["password"] = "private"
	case "create-account":
		password = rand.Text()
		fields["account"] = v.User
		fields["password"] = "private"
	case "request-code":
		fields["account"] = v.User
	case "login-code":
		fields["code"] = "000000"
	case "create-key":
		fields["scope"] = v.Scope
	case "submit":
		fields = v.Fields
	case "checkout":
		fields = v.Card.placeholders()
	}
	sent := time.Now().Unix()
	var r response
	var e error
	if op == "observe-account" {
		b, e := v.page(v.Form, auth)
		if e != nil {
			return nil, e
		}
		out, e := v.run(v.ctx, v.siteHTTP.base()+v.Form, b, object{"operation": "review", "identity": v.Identity})
		if e != nil || out["identity"] != v.User {
			return nil, uncertain
		}
		return object{"id": v.id, "document_sha256": hash(string(b))}, nil
	}
	if op == "login-link" {
		token, err := v.loginCredential()
		if err != nil {
			return nil, err
		}
		r, e = v.exchange("GET", v.Submit+"?token="+token, "", "", nil)
	} else {
		if v.Offer != nil {
			fields["assent"] = "yes"
		}
		body, err := v.form(auth, fields)
		if err != nil {
			return nil, err
		}
		if op == "login-code" {
			code, e := v.loginCredential()
			if e != nil {
				return nil, e
			}
			body.Set("code", code)
		}
		if password != "" {
			body.Set("password", password)
		}
		if op == "checkout" {
			return v.purchaseCard(auth, body)
		}
		r, e = v.exchange("POST", v.Submit, auth, "application/x-www-form-urlencoded", []byte(body.Encode()))
	}
	receipt, e := v.confirm(r, e)
	if e != nil {
		return nil, e
	}
	result := object{"id": v.id, "receipt_sha256": hash(str(receipt["receipt"]))}
	if op == "request-code" {
		challenge := str(receipt["challenge"])
		if !opaque.MatchString(challenge) {
			return nil, uncertain
		}
		result["challenge"] = v.seal("challenge", strconv.FormatInt(sent, 10)+"/"+challenge, sent+300)
	}
	if op == "login" || op == "login-code" || op == "login-link" || op == "create-account" {
		c, until, e := cookie(r, "__Host-session")
		if e != nil || !v.probe(c, false) {
			return nil, uncertain
		}
		result["session"] = v.seal("session", c, until)
		if op == "create-account" {
			result["password"] = v.seal("password", password, time.Now().Unix()+86400*90)
		}
	} else if len(r.headers.Values("Set-Cookie")) != 0 {
		return nil, uncertain
	}
	if op == "create-key" {
		token := str(receipt["api_key"])
		if receipt["scope"] != v.Scope || len(token) < 16 || !opaque.MatchString(token) || strings.HasPrefix(token, "__Host-") || !v.probe(token, true) {
			return nil, uncertain
		}
		result["key"] = v.seal("key:"+v.Scope, token, time.Now().Unix()+86400*90)
	}
	return result, nil
}
func (v vendor) confirm(r response, e error) (object, error) {
	x := r.object()
	if e != nil || r.status != 200 && r.status != 201 || x["ok"] != true || x["account"] != v.User || !opaque.MatchString(str(x["receipt"])) {
		return nil, uncertain
	}
	if t := v.Offer; t != nil && (x["terms_sha256"] != hash(t.Text) || x["currency"] != "USD" || x["amount_cents"] != float64(t.Base) || x["maximum_usage_cents"] != float64(t.Usage) || x["all_renewals_cents"] != float64(t.Renewal)) {
		return nil, uncertain
	}
	return x, nil
}
func (v vendor) form(auth string, fields map[string]string) (url.Values, error) {
	doc, e := v.page(v.Form, auth)
	if e != nil {
		return nil, e
	}
	o := object{"operation": "submit", "fields": fields, "button": v.Button, "identity": v.Identity}
	if t := v.Offer; t != nil {
		if hash(string(doc)) != t.Form {
			return nil, uncertain
		}
		o["terms"] = t.Element
		o["checkbox"] = "assent"
	}
	if v.Card != nil {
		o["checkout"] = v.Card.Element
	}
	result, e := v.run(v.ctx, v.siteHTTP.base()+v.Form, doc, o)
	tr := obj(result["submission"])
	if e != nil || tr["method"] != "POST" || tr["url"] != v.siteHTTP.base()+v.Submit || tr["type"] != "application/x-www-form-urlencoded" || auth != "" && result["identity"] != v.User || v.Offer != nil && result["terms"] != v.Offer.Text || v.Card != nil && result["checkout"] != v.Card.Summary {
		return nil, uncertain
	}
	body, e := url.ParseQuery(str(tr["body"]))
	if e != nil || len(body) != len(fields) {
		return nil, uncertain
	}
	for k, value := range fields {
		if len(body[k]) != 1 || body.Get(k) != value {
			return nil, uncertain
		}
	}
	return body, nil
}
