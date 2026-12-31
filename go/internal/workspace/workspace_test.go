package workspace

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/action"
)

type trip func(*http.Request) (*http.Response, error)

func (t trip) RoundTrip(r *http.Request) (*http.Response, error) { return t(r) }
func reply(code int, v any) (*http.Response, error) {
	return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(string(args(v))))}, nil
}
func fixture(j job, transport trip) *broker {
	return &broker{sitesPin: hash("synthetic"), client: &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		config: config{Jobs: map[string]job{"trial": j}, Secrets: map[string]string{"api": hash("test")}}}
}
func testJob(op string, v any) job {
	return job{Account: "synthetic", Operation: op, Credential: "api", Review: hash("review"), Expires: time.Now().Unix() + 120, Args: args(v)}
}

type control struct {
	changed  bool
	cleanups int
	expires  int64
	revoked  bool
	reserved map[string]bool
	plan     action.Plan
}

func (c *control) call(_ string, a, out any) error {
	req := obj(a)
	switch req["mode"] {
	case "prepare":
		c.plan = req["plan"].(action.Plan)
		return json.Unmarshal([]byte("{}"), out)
	case "reserve":
		c.plan = req["plan"].(action.Plan)
		key := c.plan.Key
		if key == "" {
			key = fingerprint(c.plan)
		}
		if c.reserved == nil {
			c.reserved = map[string]bool{}
		}
		if c.reserved[key] {
			return invalid
		}
		c.reserved[key] = true
		until := c.expires
		if until == 0 {
			until = time.Now().Unix() + 120
		}
		return json.Unmarshal(args(object{"permitted": true, "expires": until, "seq": 1, "id": key}), out)
	case "check", "cleanup":
		if req["mode"] == "cleanup" {
			c.cleanups++
		} else if c.changed {
			return invalid
		}
		if c.revoked || c.expires > 0 && c.expires <= time.Now().Unix() {
			return invalid
		}
	case "finish":
	default:
		return invalid
	}
	return nil
}
func (c *control) run(w *broker, mode string) (object, error) {
	req := object{"adapter": "workspace", "mode": mode, "input": object{"task": "trial"}}
	if mode == "reserve" {
		req["proof"] = object{}
	}
	v, err := action.Execute(context.Background(), args(req), map[string]action.Handler{"workspace": w.handle}, c.call, func(string) bool { return true })
	return obj(v), err
}
func TestSitesSpendRecheckAndReceipt(t *testing.T) {
	x := purchase{Token: "operator", Plan: "basic", Frequency: "monthly", Price: 1500, Contract: hash("finite")}
	j := testJob("subscribe", x)
	j.Maximum = 3000
	for _, mode := range []string{"ok", "withdraw", "duplicate", "missing", "bad-price", "wrong-token"} {
		t.Run(mode, func(t *testing.T) {
			c := new(control)
			n := 0
			w := fixture(j, func(r *http.Request) (*http.Response, error) {
				if r.Header.Get("Authorization") != "Bearer "+hash("test") || r.URL.Host != "api.cloudflare.com" {
					t.Fatal("wrong API destination")
				}
				n++
				var result any
				switch n {
				case 1:
					if !strings.HasSuffix(r.URL.Path, "/tokens/verify") {
						t.Fatal(r.URL.Path)
					}
					result = object{"id": "operator", "status": "active"}
					if mode == "wrong-token" {
						obj(result)["id"] = "other"
					}
				case 2:
					if r.Method != "GET" || !strings.HasSuffix(r.URL.Path, "/subscriptions") {
						t.Fatal(r.URL.Path)
					}
					result = []any{}
					if mode == "duplicate" {
						result = []any{object{"rate_plan": object{"id": "basic"}}}
					}
					if mode == "withdraw" {
						c.revoked = true
					}
				case 3:
					if r.Method != "POST" {
						t.Fatal("not a buy")
					}
					result = object{"id": "order", "rate_plan": object{"id": "basic"}, "state": "Paid", "price": 15, "currency": "USD", "frequency": "monthly", "current_period_end": "2035-02-02T00:00:00Z", "billing_history_id": "invoice"}
					if mode == "bad-price" {
						obj(result)["price"] = 14
					}
					if mode == "missing" {
						delete(obj(result), "billing_history_id")
					}
				default:
					t.Fatal("repeated")
				}
				return reply(200, object{"success": true, "result": result})
			})
			preview, err := c.run(w, "prepare")
			if err != nil || n != 0 || strings.Contains(string(args(preview)), hash("test")) || c.plan.Amount != 3000 || c.plan.Unit != "usd_cent" {
				t.Fatal("prepare leakage or dispatch", err)
			}
			out, err := c.run(w, "reserve")
			if err != nil {
				t.Fatal(err)
			}
			if mode == "ok" {
				want := object{"id": c.plan.Key, "account_sha256": w.sitesPin, "billing_id_sha256": hash("invoice"), "amount_cents": 1500}
				if n != 3 || out["state"] != "recorded" || fingerprint(out["receipt"]) != fingerprint(want) {
					t.Fatal(out)
				}
			} else if out["state"] != "unknown" || n != map[string]int{"missing": 3, "bad-price": 3, "withdraw": 2, "duplicate": 2, "wrong-token": 1}[mode] {
				t.Fatal(mode, n, out)
			}
			j2 := j
			j2.Review = hash("replacement")
			w.Jobs["trial"] = j2
			if _, err = c.run(w, "reserve"); err == nil {
				t.Fatal("replayed")
			}
		})
	}
}
func TestJobBoundary(t *testing.T) {
	if h, e := New(func(string) string { return "" }, nil); e != nil || h != nil {
		t.Fatal("enabled")
	}
	j := testJob("buy", purchase{Token: "id", Zone: "x", Domain: "example.test", Price: 500, Renewal: 1000, Contract: hash("ceil")})
	j.Maximum = 1200
	w := fixture(j, nil)
	if _, _, err := w.compile(j); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "fixture.json")
	if err := os.WriteFile(path, args(w.config), 0600); err != nil {
		t.Fatal(err)
	}
	if _, e := New(func(string) string { return path }, nil); e == nil {
		t.Fatal("wrong Sites account")
	}
	for _, raw := range []string{`{"task":"trial","url":"https://example.test"}`, `{"task":"trial","Task":"trial"}`, `{"task":"trial","task":"trial"}`, `{"task":"missing"}`} {
		if _, e := w.handle(context.Background(), []byte(raw), nil); e == nil {
			t.Fatal(raw)
		}
	}
	j.Expires = 10
	w.Jobs["trial"] = j
	if _, e := new(control).run(w, "reserve"); e == nil {
		t.Fatal("expired job")
	}
}

func TestStaticBodyBound(t *testing.T) {
	x := release{Revision: 4, Control: "control.example.test", Host: "stage.example.test", Exposure: hash("no overage"), Files: map[string]string{"/index.html": "b2s="}}
	j := testJob("publish", x)
	w := fixture(j, func(r *http.Request) (*http.Response, error) {
		var body object
		if r.URL.String() != "https://control.example.test/revision" || json.NewDecoder(r.Body).Decode(&body) != nil || fingerprint(body["args"]) != fingerprint(x) {
			t.Fatal("wrong release")
		}
		return reply(200, object{"id": body["id"], "revision": 5, "operation": "publish"})
	})
	if out, e := new(control).run(w, "reserve"); e != nil || out["state"] != "recorded" {
		t.Fatal(e, out)
	}
	x.Redirects = map[string]string{"/out.html": "//outside.example"}
	j.Args = args(x)
	if _, _, e := w.compile(j); e == nil {
		t.Fatal("external redirect")
	}
	x.Redirects = nil
	x.Files["/payload.js"] = "b2s="
	j.Args = args(x)
	if _, _, e := w.compile(j); e == nil {
		t.Fatal("script")
	}
	j.Operation = "freeze"
	if _, _, e := w.compile(j); e == nil {
		t.Fatal("release disguised as freeze")
	}
}

func TestWriteKeysSurviveChangedProofAndRequest(t *testing.T) {
	q := resource{Token: "old", Exposure: hash("limit"), Zone: "id", Domain: "example.test", Project: "shop", Resource: "queue", Value: "dispatch"}
	f := flow{origin: testOrigin, Session: "first", Form: "/form", Button: "click", Identity: "who", Submit: "/request", User: "shop", Fields: map[string]string{"order": "ABC"}}
	for _, j := range []job{testJob("enqueue", q), testJob("submit", f)} {
		if j.Operation == "submit" {
			j.Account = "vendor"
		}
		w := fixture(j, nil)
		before, _, e := w.compile(j)
		if e != nil || before.Key == "" {
			t.Fatal("missing key", j.Operation)
		}
		j.Expires += 300
		j.Review = hash("replacement")
		if j.Operation == "enqueue" {
			q.Token = "new"
			q.Exposure = hash("new-limit")
			j.Args = args(q)
		} else {
			f.Session = "renewed"
			j.Args = args(f)
		}
		j.Args = append([]byte("    "), j.Args...)
		after, _, e := w.compile(j)
		if e != nil || before.Key != after.Key {
			t.Fatal("logical key changed", e)
		}
		j.AsOf = 1
		if _, _, e := w.compile(j); e == nil {
			t.Fatal("write requested alternate timestamp")
		}
	}
}

func TestInstalledJobWithdrawal(t *testing.T) {
	j := testJob("browse", page{origin: testOrigin, Path: "/catalog"})
	j.Credential = ""
	path := filepath.Join(t.TempDir(), "jobs")
	if e := os.WriteFile(path, args(config{Jobs: map[string]job{"trial": j}}), 0600); e != nil {
		t.Fatal(e)
	}
	h, e := New(func(k string) string {
		if k == "OFFICE_WORKSPACE_FILE" {
			return path
		}
		return ""
	}, nil)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = h(context.Background(), args(object{"task": "trial"}), func(p action.Plan, f func(string) (any, error)) (any, error) {
		if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
		// The changed pin blocks even before calling the authority or HTTP client.
		return f(p.Key)
	}); e == nil {
		t.Fatal("withdrawal ignored")
	}
	if _, e = h(context.Background(), args(object{"task": "trial"}), nil); e == nil {
		t.Fatal("stale in-memory configuration")
	}
}

func TestSitesHoldCanAdvanceOverRelease(t *testing.T) {
	for _, op := range []string{"freeze", "pause", "restore", "thaw"} {
		x := release{Control: "control.example.test", Revision: 7}
		if op == "pause" || op == "restore" {
			x.Host = "stage.example.test"
		}
		w := fixture(testJob(op, x), func(r *http.Request) (*http.Response, error) {
			var body object
			if json.NewDecoder(r.Body).Decode(&body) != nil {
				t.Fatal("body")
			}
			return reply(200, object{"id": body["id"], "operation": op, "revision": 9})
		})
		out, e := new(control).run(w, "reserve")
		if e != nil || (out["state"] == "recorded") != (op == "freeze" || op == "pause") {
			t.Fatal(op, e, out)
		}
	}
}
