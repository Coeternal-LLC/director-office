package workspace

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/action"
	"github.com/Coeternal-LLC/director-office/go/internal/eth"
)

const account = "11111111-1111-1111-1111-111111111111"
const handle = "22222222-2222-2222-2222-222222222222"

var testOrigin = origin{"vendor.example.test", "192.0.2.1"}

func signedIn(t *testing.T, w *broker, f flow, j job) vendor {
	t.Helper()
	return vendor{siteHTTP{&session{broker: w, job: j, secret: w.Secrets[j.Credential]}, f.origin}, f}
}
func sessionReply(t *testing.T, body object) (*http.Response, error) {
	r, _ := reply(200, body)
	r.Header.Set("Set-Cookie", "__Host-session=private-cookie; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=120")
	return r, nil
}
func TestChromiumSessionMailAndRevocation(t *testing.T) {
	user := "office@example.test"
	login := flow{origin: testOrigin, User: user, Form: "/login", Submit: "/auth", Button: "ok", Password: "login"}
	j := testJob("login", login)
	revoked, badMail := false, false
	cookieHits := 0
	w := fixture(j, func(r *http.Request) (*http.Response, error) {
		if r.Host == "api.resend.com" {
			if r.Header.Get("Authorization") != "Bearer "+hash("mail") || r.Header.Get("Cookie") != "" {
				t.Fatal("wrong mail credential")
			}
			text := "Sign in " + user + " challenge123 https://" + testOrigin.Host + "/auth?token=" + hash("token")
			if badMail {
				text = strings.Replace(text, "vendor", "recovery", 1)
			}
			return reply(200, object{"id": account, "from": "login@vendor.example.test", "to": []string{user}, "subject": "Sign in", "text": text, "headers": object{}, "authentication": object{"dkim": "pass", "dmarc": "pass"}, "created_at": time.Now().UTC().Format(time.RFC3339)})
		}
		if r.Host != testOrigin.Host || r.Header.Get("Authorization") != "" {
			t.Fatal("wrong credential")
		}
		switch r.URL.Path {
		case "/login":
			return html(`<form method="POST" action="/auth"><input name="account" id="account"><input type="password" name="password" id="password"><button id="ok">OK</button></form>`)
		case "/auth":
			if r.Method == "POST" {
				if r.ParseForm() != nil || r.PostForm.Get("password") != hash("login") || r.PostForm.Get("account") != user {
					t.Fatal("placeholder transmitted")
				}
			} else if r.URL.Query().Get("token") != hash("token") {
				t.Fatal("unexpected login")
			}
			revoked = false
			return sessionReply(t, object{"ok": true, "account": user, "receipt": "receipt"})
		case "/identity":
			if r.Header.Get("Cookie") != "__Host-session=private-cookie" {
				t.Fatal("missing cookie")
			}
			cookieHits++
			if revoked {
				return reply(401, object{})
			}
			return reply(200, object{"authenticated": true, "account": user})
		case "/logout":
			revoked = true
			return reply(204, nil)
		default:
			t.Fatal(r.URL.Path)
			return nil, nil
		}
	})
	w.sitesPin = hash("other")
	w.renderer = chrome(t)
	w.Secrets["login"] = hash("login")
	w.Secrets["mail"] = hash("mail")
	c := new(control)
	out, e := c.run(w, "reserve")
	session := str(obj(out["receipt"])["session"])
	if e != nil || session == "" || bytes.Contains(args(out), []byte("private-cookie")) || cookieHits != 1 {
		t.Fatal("login failed", e, out["state"])
	}
	f := flow{origin: testOrigin, User: user, Session: session}
	for _, op := range []string{"session", "logout"} {
		j = testJob(op, f)
		w.Jobs["trial"] = j
		if out, e = c.run(w, "reserve"); e != nil || out["state"] != "recorded" {
			t.Fatal(op, e)
		}
	}
	if !revoked || cookieHits != 3 {
		t.Fatal("no revocation probe")
	}
	f.User = "other@example.test"
	j = testJob("session", f)
	w.Jobs["trial"] = j
	if out, e = c.run(w, "reserve"); e != nil || out["state"] != "unknown" || cookieHits != 3 {
		t.Fatal("cross-account replay")
	}
	f = flow{origin: testOrigin, User: user, Submit: "/auth"}
	sealed := signedIn(t, w, f, j).seal("challenge", fmt.Sprintf("%d/challenge123", time.Now().Unix()), time.Now().Unix()+60)
	f.Mail = &challenge{Token: "mail", Message: account, Sender: "login@vendor.example.test", Subject: "Sign in", Template: "Sign in {account} {challenge} {credential}", Sealed: sealed}
	j = testJob("login-link", f)
	w.Jobs["trial"] = j
	if out, e = c.run(w, "reserve"); e != nil || out["state"] != "recorded" || bytes.Contains(args(out), []byte(hash("token"))) {
		t.Fatal("mail redemption", e, out["state"])
	}
	if _, e = c.run(w, "reserve"); e == nil {
		t.Fatal("duplicate redemption")
	}
	badMail = true
	if out, e = new(control).run(w, "reserve"); e != nil || out["state"] != "unknown" {
		t.Fatal("outside link")
	}
}
func TestSIWESignedLoginAndNoValueScope(t *testing.T) {
	seed := bytes.Repeat([]byte{4}, 32)
	a, _ := eth.NewAccount(seed)
	x := identity{origin: testOrigin, App: "app", Compose: "compose", Project: "sales", Address: a.Hex(), Chain: 8453, Nonce: "Demo1010"}
	j := testJob("siwe", x)
	j.Credential = ""
	for _, scope := range []string{"sign_in_only", "pay", "short-lease", "halt", "expired", "lost-logout", "lost-still-active", "lost-no-readback", "lost-new-cookie", "append-before-probe", "append-after-probe"} {
		c := new(control)
		if scope == "short-lease" {
			c.expires = time.Now().Unix() + 60
		}
		revoked, verified := false, false
		lost, readbacks := strings.HasPrefix(scope, "lost-"), 0
		w := fixture(j, func(r *http.Request) (*http.Response, error) {
			if r.Host != testOrigin.Host {
				t.Fatal("origin")
			}
			switch r.URL.Path {
			case "/siwe/verify":
				verified = true
				c.changed = scope == "append-before-probe"
				var v map[string]string
				if json.NewDecoder(r.Body).Decode(&v) != nil {
					t.Fatal("malformed")
				}
				got, e := eth.PersonalSigner([]byte(v["message"]), v["signature"])
				if e != nil || got != a.Address || !strings.Contains(v["message"], "Nonce: Demo1010\n") || !strings.HasSuffix(v["message"], c.plan.Key) {
					t.Fatal("wrong signer or bytes")
				}
				res, _ := reply(204, nil)
				res.Header.Set("Set-Cookie", "__Host-siwe=private-cookie; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=120")
				return res, nil
			case "/siwe/session":
				if scope == "halt" {
					c.revoked = true
				}
				if scope == "expired" {
					c.expires = 1
				}
				if revoked {
					readbacks++
					if r.Method != "GET" || r.Header.Get("Cookie") != "__Host-siwe=private-cookie" || r.Header.Get("Authorization") != "" || r.URL.RawQuery != "" {
						t.Fatal("wrong SIWE readback")
					}
					switch scope {
					case "lost-still-active":
						return reply(200, object{"session_id": c.plan.Key})
					case "lost-no-readback":
						return nil, uncertain
					case "lost-new-cookie":
						res, _ := reply(401, nil)
						res.Header.Set("Set-Cookie", "__Host-siwe=other; Secure; HttpOnly; Path=/")
						return res, nil
					}
					return reply(401, nil)
				}
				if scope == "append-before-probe" {
					t.Fatal("new session inspection after append")
				}
				observed := scope
				if lost {
					observed = "sign_in_only"
				}
				if scope == "append-after-probe" {
					c.changed = true
					observed = "sign_in_only"
				}
				return reply(200, object{"address": a.Hex(), "scope": observed, "account": j.Account, "session_id": c.plan.Key, "chain_id": 8453, "expires_at": time.Now().Unix() + 60})
			case "/siwe/logout":
				if r.Header.Get("Cookie") != "__Host-siwe=private-cookie" || r.Method != "POST" {
					t.Fatal("different logout")
				}
				revoked = true
				if lost {
					return nil, uncertain
				}
				return reply(204, nil)
			}
			return nil, invalid
		})
		w.info = func() (object, error) { return object{"app_id": "app", "compose_hash": "compose"}, nil }
		w.derive = func(k, alg string) ([]byte, error) {
			if !strings.Contains(k, "/siwe/manager/sign-in-only/") || alg != "secp256k1" {
				t.Fatal("non-identity key requested")
			}
			return bytes.Clone(seed), nil
		}
		out, e := c.run(w, "reserve")
		urgent := scope == "halt" || scope == "expired" || lost && scope != "lost-logout"
		if lost && (readbacks != 1 || out["state"] != "unknown") {
			t.Fatal("lost logout needs exactly one readback and an unresolved outcome", scope, readbacks, out)
		}
		if (lost || strings.HasPrefix(scope, "append-")) && c.cleanups != 2 {
			t.Fatal("expected logout and confirmation", scope, c.cleanups)
		}
		if e != nil || verified != (scope != "short-lease") || revoked != (scope == "sign_in_only" || scope == "pay" || lost || c.changed) ||
			(out["urgent"] == true) != urgent || strings.Contains(string(args(out)), "private-cookie") ||
			(scope == "sign_in_only" || scope == "append-after-probe") != (out["state"] == "recorded") {
			t.Fatal(scope, e, out)
		}
		if _, e = c.run(w, "reserve"); e == nil {
			t.Fatal("nonce replay")
		}
	}
}
func TestChromiumPrepaidCheckoutAndSettlement(t *testing.T) {
	c := card{Token: "issuer", Program: account, Instrument: handle, Merchant: "shop", Descriptor: "Test Shop", Invoice: "order", Amount: 100, Element: "order", Summary: "Test Shop | order | USD 1.00 | Pay once, no renewal", Prepaid: hash("prepaid"), Ceiling: hash("settlement")}
	doc := `<p id="who">shop</p><p id="terms">Offer</p><p id="order">` + c.Summary + `</p><form method="POST" action="/paid"><input name="pan" id="pan"><input name="exp_month" id="exp_month"><input name="exp_year" id="exp_year"><input name="cvv" id="cvv"><input name="assent" value="yes" type="checkbox" id="assent"><button id="pay">Pay</button></form>`
	offer := terms{Element: "terms", Text: "Offer", Agent: true, Authority: hash("authority"), Ceiling: hash("max"), Form: hash(doc), Base: 100}
	f := flow{origin: testOrigin, User: "shop", Identity: "who", Form: "/form", Submit: "/paid", Button: "pay", Offer: &offer, Card: &c}
	j := testJob("checkout", f)
	j.Account = account
	j.Maximum = 100
	state := "PAUSED"
	status := "PENDING"
	sent := 0
	pan := strings.Repeat("0", 15) + "1"
	w := fixture(j, func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "api.lithic.com" {
			if r.Header.Get("Authorization") != hash("issuer") || r.Header.Get("Cookie") != "" {
				t.Fatal("invalid issuer credentials")
			}
			if r.URL.Path == "/v1/transactions" {
				amt := 0
				if status == "SETTLED" {
					amt = 100
				}
				return reply(200, object{"has_more": false, "data": []object{{"status": status, "token": account, "account_token": account, "card_token": handle, "merchant": object{"descriptor": c.Descriptor, "acceptor_id": "shop"}, "merchant_currency": "USD", "amounts": object{"cardholder": object{"currency": "USD"}}, "amount": 100, "authorization_amount": 100, "settled_amount": amt}}})
			}
			if r.Method == "PATCH" {
				var x object
				json.NewDecoder(r.Body).Decode(&x)
				state = str(x["state"])
			}
			return reply(200, object{"state": state, "token": handle, "account_token": account, "card_program_token": account, "spend_limit": 100, "spend_limit_duration": "TRANSACTION", "cardholder_currency": "USD", "type": "SINGLE_USE", "pan": pan, "exp_year": "2099", "exp_month": "12", "cvv": "001"})
		}
		switch r.URL.Path {
		case "/identity":
			return reply(200, object{"authenticated": true, "account": "shop"})
		case "/form":
			return html(doc)
		case "/paid":
			b, _ := io.ReadAll(r.Body)
			if state != "OPEN" || !strings.Contains(string(b), "pan="+pan) || r.Header.Get("Authorization") != "" {
				t.Fatal("dispatch")
			}
			sent++
			return reply(201, object{"ok": true, "account": "shop", "receipt": "ABC", "merchant_id": "shop", "invoice": "order", "currency": "USD", "amount_cents": 100, "maximum_usage_cents": 0, "all_renewals_cents": 0, "terms_sha256": hash("Offer"), "card_saved": false, "payment_mode": "one_time"})
		}
		return nil, invalid
	})
	w.renderer = chrome(t)
	w.Secrets["issuer"] = hash("issuer")
	f.Session = signedIn(t, w, f, j).seal("session", "__Host-session=private", time.Now().Unix()+60)
	j.Args = args(f)
	w.Jobs["trial"] = j
	ctl := new(control)
	out, e := ctl.run(w, "reserve")
	if e != nil || sent != 1 || state != "CLOSED" || obj(out["receipt"])["settlement"] != "unverified" || strings.Contains(string(args(out)), pan) {
		t.Fatal(e, out["state"], sent, state)
	}
	if _, e = ctl.run(w, "reserve"); e == nil {
		t.Fatal("invoice replay")
	}
	f = flow{origin: testOrigin, User: "shop", Card: &c}
	for i, s := range []string{"PENDING", "SETTLED", "REVERSED"} {
		status = s
		j = testJob("card-status", f)
		j.Account = account
		j.AsOf = int64(i + 1)
		j.Review = hash(s)
		w.Jobs["trial"] = j
		out, e = ctl.run(w, "reserve")
		if e != nil || s == "REVERSED" && out["state"] != "unknown" || s != "REVERSED" && obj(out["receipt"])["status"] != s {
			t.Fatal(s, e, out)
		}
	}
}

func TestChromiumAccountTermsKeyAndSubmit(t *testing.T) {
	f := flow{origin: testOrigin, User: "store", Form: "/form", Submit: "/execute", Button: "ok"}
	prefix := `<p id="who">store</p><p id="offer">No fees</p><form method="POST" action="/execute">`
	suffix := `<button id="ok">Go</button></form>`
	accept := `<input type="checkbox" id="assent" name="assent" value="yes">`
	document := prefix + `<input id="account" name="account"><input type="password" id="password" name="password">` + accept + suffix
	terms := terms{Element: "offer", Text: "No fees", Agent: true, Authority: hash("agency"), Ceiling: hash("ceiling"), Form: hash(document)}
	f.Offer = &terms
	j := testJob("create-account", f)
	j.Account = "retail"
	pending := j.Operation
	posted, revoked := 0, false
	w := fixture(j, func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/form":
			return html(document)
		case "/identity":
			return reply(200, object{"authenticated": true, "account": "store"})
		case "/keys/check":
			if revoked {
				return reply(401, nil)
			}
			if r.Header.Get("Authorization") != "Bearer "+hash("read-only") {
				t.Fatal("probe wrong key")
			}
			return reply(200, object{"active": true, "account": "store", "scope": "catalog.read"})
		case "/keys/revoke":
			revoked = true
			return reply(204, nil)
		case "/execute":
			if r.ParseForm() != nil {
				t.Fatal("malformed form")
			}
			posted++
			data := object{"receipt": "ack", "ok": true, "account": "store", "terms_sha256": hash("No fees"), "amount_cents": 0, "maximum_usage_cents": 0, "all_renewals_cents": 0, "currency": "USD"}
			switch pending {
			case "create-account":
				if len(r.PostForm.Get("password")) < 16 || r.PostForm.Get("account") != "store" || r.PostForm.Get("assent") != "yes" {
					t.Fatal("bad signup")
				}
				return sessionReply(t, data)
			case "create-key":
				if r.PostForm.Get("scope") != "catalog.read" {
					t.Fatal("wrong scope")
				}
				data["scope"] = "catalog.read"
				data["api_key"] = hash("read-only")
			case "submit":
				if r.PostForm.Get("note") != "one" {
					t.Fatal("wrong field")
				}
			case "accept":
				if r.PostForm.Get("assent") != "yes" {
					t.Fatal("no consent")
				}
			}
			return reply(201, data)
		}
		return nil, invalid
	})
	w.renderer = chrome(t)
	ctl := new(control)
	run := func(op string, ok bool) object {
		pending = op
		j.Operation = op
		j.Args = args(f)
		w.Jobs["trial"] = j
		out, e := ctl.run(w, "reserve")
		if e != nil || (out["state"] == "recorded") != ok || bytes.Contains(args(out), []byte(hash("read-only"))) {
			t.Fatal(op, e, out["state"])
		}
		return obj(out["receipt"])
	}
	signup := run("create-account", true)
	if str(signup["password"]) == "" || str(signup["session"]) == "" {
		t.Fatal("unsealed account")
	}
	f.Session = str(signup["session"])
	f.Identity = "who"
	document = prefix + accept + suffix
	terms.Form = hash(document)
	run("accept", true)
	f.Offer = nil
	f.Fields = map[string]string{"note": "one"}
	document = prefix + `<input id="note" name="note">` + suffix
	run("submit", true)
	f.Fields = nil
	f.Scope = "catalog.read"
	document = prefix + `<input id="scope" name="scope">` + suffix
	key := run("create-key", true)
	f = flow{origin: testOrigin, User: "store", Scope: "catalog.read", Secret: str(key["key"])}
	run("check-key", true)
	run("revoke-key", true)
	if posted != 4 || !revoked {
		t.Fatal(posted, revoked)
	}
	f.Scope = "account.write"
	j.Args = args(f)
	if _, _, e := w.compile(j); e == nil {
		t.Fatal("admin key accepted")
	}
}

// Simulate a disconnect immediately after opening, before the purchase can
// be sent. Cleanup may outlive the HTTP request, never the actual authority.
func TestInterruptedCardClosure(t *testing.T) {
	for _, mode := range []string{"disconnect", "halt", "expired", "withdrawn", "lost", "short-job", "short-lease", "short-request", "halt-reply", "expired-reply", "slow-open", "append-open", "append-reply", "lost-close", "lost-readback"} {
		t.Run(mode, func(t *testing.T) {
			timeout := 2 * time.Minute
			if mode == "short-request" {
				timeout = time.Minute
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			c := &card{Token: "issuer", Program: account, Instrument: handle, Amount: 100}
			j := testJob("checkout", object{})
			j.Account = account
			state, current := "PAUSED", true
			ctl := new(control)
			if mode == "short-job" {
				j.Expires = time.Now().Unix() + 69
			}
			if mode == "short-lease" {
				ctl.expires = time.Now().Unix() + 69
			}
			var s *session
			var archived object
			sent := 0
			w := fixture(j, func(r *http.Request) (*http.Response, error) {
				if r.URL.Host == testOrigin.Host && r.URL.Path == "/paid" {
					sent++
					switch mode {
					case "append-reply":
						ctl.changed = true
					case "halt-reply":
						ctl.revoked = true
					case "expired-reply":
						s.Expires = 1
					default:
						t.Fatal("unexpected purchase")
					}
					return nil, uncertain
				}
				if r.URL.Host != "api.lithic.com" || r.URL.Path != "/v1/cards/"+handle {
					t.Fatal("unexpected purchase or other dispatch")
				}
				if r.Method == "GET" && state == "OPEN" {
					t.Fatal("extra GET before emergency closure")
				}
				if r.Method == "GET" && state == "CLOSED" && mode == "lost-readback" {
					return nil, uncertain
				}
				if r.Method == "PATCH" {
					var p object
					json.NewDecoder(r.Body).Decode(&p)
					state = str(p["state"])
					if state == "OPEN" {
						switch mode {
						case "append-open", "lost-close", "lost-readback":
							ctl.changed = true
						case "disconnect":
							cancel()
						case "slow-open":
							s.Expires = time.Now().Unix() + 30
						case "halt":
							ctl.revoked = true
						case "expired":
							s.Expires = 1
						case "withdrawn":
							current = false
						case "lost":
							return nil, uncertain
						}
					} else if state != "CLOSED" || r.Context().Err() != nil {
						t.Fatal("bad closure")
					} else if mode == "lost-close" {
						return nil, uncertain
					}
				}
				return reply(200, object{"state": state, "token": handle, "account_token": account, "card_program_token": account, "spend_limit": 100, "spend_limit_duration": "TRANSACTION", "cardholder_currency": "USD", "type": "SINGLE_USE", "pan": strings.Repeat("1", 16), "exp_year": "2099", "exp_month": "12", "cvv": "001"})
			})
			w.current = func() bool { return current }
			w.Secrets["issuer"] = hash("issuer")
			keep := action.Archive(func(record object) error { archived = obj(record["receipt"]); return nil })
			handler := func(cx context.Context, _ json.RawMessage, run action.Run) (any, error) {
				return run(action.Plan{Capability: "3.5", Operation: "checkout", Payload: object{}, Key: hash("unique")}, func(id string) (any, error) {
					s = &session{broker: w, job: j, ctx: cx, id: id}
					v := vendor{siteHTTP{s, testOrigin}, flow{Card: c, Submit: "/paid"}}
					return v.purchaseCard("", url.Values{})
				})
			}
			result, err := keep.Execute(ctx, args(object{"mode": "reserve", "adapter": "workspace", "input": object{}, "proof": object{}}), map[string]action.Handler{"workspace": handler}, ctl.call, func(string) bool { return true })
			closed := mode == "disconnect" || mode == "lost" || mode == "slow-open" || ctl.changed
			if closed && ctl.cleanups != 2 {
				t.Fatal("expected CLOSED then readback", ctl.cleanups)
			}
			paused := strings.HasPrefix(mode, "short-")
			if err != nil || obj(result)["state"] != "unknown" || (state == "CLOSED") != closed || (state == "PAUSED") != paused ||
				(archived["urgent"] != nil) != (state == "OPEN" || mode == "lost-readback") || sent > 1 || (sent == 1) != strings.HasSuffix(mode, "-reply") || strings.Contains(string(args(result)), handle) {
				t.Fatal(err, result, state, archived)
			}
		})
	}
}

func TestUrgentClosureStatusIsPrivate(t *testing.T) {
	c := card{Token: "issuer", Program: account, Instrument: handle, Merchant: "shop", Descriptor: "Test Shop", Invoice: "order", Amount: 100, Prepaid: hash("prepaid"), Ceiling: hash("settlement")}
	j := testJob("close-card", flow{origin: testOrigin, User: "shop", Card: &c})
	j.Account = account
	w := fixture(j, func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "api.lithic.com" || r.URL.Path != "/v1/cards/"+handle || r.Method != "GET" {
			t.Fatal("unexpected request")
		}
		return nil, uncertain
	})
	w.Secrets["issuer"] = hash("issuer")
	out, e := new(control).run(w, "reserve")
	if e != nil || out["state"] != "unknown" || out["urgent"] != true || strings.Contains(string(args(out)), handle) || out["receipt"] != nil {
		t.Fatal(e, out)
	}
}

func TestCleanupCannotChangeTargetOrRepeat(t *testing.T) {
	for _, kind := range []string{"siwe", "checkout"} {
		t.Run(kind, func(t *testing.T) {
			ctl := new(control)
			handler := func(ctx context.Context, _ json.RawMessage, run action.Run) (any, error) {
				cap, endpoint, auth, verb := "3.5", "https://api.lithic.com/v1/cards/"+handle, hash("issuer"), "PATCH"
				write, read, body := endpoint, endpoint, `{"state":"CLOSED"}`
				if kind == "siwe" {
					cap, endpoint, auth, verb = "6.4", testOrigin.base(), "__Host-siwe=fixture", "POST"
					write, read, body = endpoint+"/siwe/logout", endpoint+"/siwe/session", ""
				}
				return run(action.Plan{Capability: cap, Operation: kind, Payload: object{}, Key: hash(kind)}, func(id string) (any, error) {
					j := testJob(kind, object{})
					s := session{broker: fixture(j, nil), job: j, ctx: ctx, id: id, dispatched: true}
					bound, cancel := s.cleanup(endpoint, auth)
					defer cancel()
					ctl.changed = true
					if bound.checkHTTP("GET", read, auth, nil) == nil ||
						bound.checkHTTP(verb, write+"/other", auth, []byte(body)) == nil ||
						bound.checkHTTP(verb, write, auth+"other", []byte(body)) == nil ||
						bound.checkHTTP(verb, write, auth, []byte(`{"state":"OPEN"}`)) == nil ||
						bound.checkHTTP("POST", testOrigin.base()+"/paid", auth, nil) == nil || ctl.cleanups != 0 {
						t.Fatal("cleanup allowed another operation")
					}
					if bound.checkHTTP(verb, write, auth, []byte(body)) != nil ||
						bound.checkHTTP(verb, write, auth, []byte(body)) == nil ||
						bound.checkHTTP("GET", read+"/other", auth, nil) == nil ||
						bound.checkHTTP("GET", read, auth, nil) != nil ||
						bound.checkHTTP("GET", read, auth, nil) == nil || ctl.cleanups != 2 {
						t.Fatal("expected only one exact closure and readback")
					}
					return object{"confirmed": true}, nil
				})
			}
			_, err := action.Execute(context.Background(), args(object{"mode": "reserve", "adapter": "workspace", "input": object{}, "proof": object{}}), map[string]action.Handler{"workspace": handler}, ctl.call, func(string) bool { return true })
			if err != nil || ctl.cleanups != 2 {
				t.Fatal(err, ctl.cleanups)
			}
		})
	}
}
