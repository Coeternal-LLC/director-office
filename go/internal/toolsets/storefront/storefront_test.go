package storefront

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/approval"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/shop"
	"github.com/Coeternal-LLC/director-office/go/internal/tools"
	"github.com/Coeternal-LLC/director-office/go/internal/toolsets/printify"
)

type fakeLog struct{ entries []entry.Entry }

func (l *fakeLog) All() []entry.Entry { return l.entries }

func (l *fakeLog) add(e map[string]any) int {
	e["seq"] = len(l.entries)
	b, _ := json.Marshal(e)
	var plain entry.Entry
	json.Unmarshal(b, &plain) // as the log stores it: numbers are float64
	l.entries = append(l.entries, plain)
	return len(l.entries) - 1
}

func (l *fakeLog) tool(name string, result any) int {
	return l.add(map[string]any{"kind": "result", "role": "manager", "action": "manager tool: " + name, "outcome": "success",
		"output": map[string]any{"result": result}})
}

func (l *fakeLog) decide(prop map[string]any) int {
	rs := l.add(map[string]any{"kind": "intent", "role": "director", "operation": "decide",
		"input": map[string]any{"request": map[string]any{"context": map[string]any{approval.ProposalKey: prop}}}})
	return l.add(map[string]any{"kind": "result", "role": "director", "operation": "decide", "outcome": "success",
		"refers_to": map[string]any{"seq": rs, "relation": "completes"}, "output": map[string]any{"content": "DECISION: authorize"}})
}

var settings = map[string]string{"SHOP": "testnet", "SHOP_WALLET": "testnet", "OFFICE_URL": "https://office.example",
	"STOREFRONT_ACCOUNT_ID": strings.Repeat("a", 32), "STOREFRONT_BUCKET": "store", "STOREFRONT_PUBLIC_URL": "https://store.example/",
	"STOREFRONT_ACCESS_KEY_ID": "id", "STOREFRONT_SECRET_ACCESS_KEY": "topsecret"}

func build(t *testing.T, change map[string]string) (*Storefront, string) {
	t.Helper()
	ts, why, err := New(func(k string) string {
		if v, ok := change[k]; ok {
			return v
		}
		return settings[k]
	})
	if err != nil {
		t.Fatal("an error would turn the whole manager off:", err)
	}
	s, _ := ts.(*Storefront)
	return s, why
}

func TestSettings(t *testing.T) {
	if s, why := build(t, map[string]string{"SHOP_WALLET": ""}); s != nil || why == "" {
		t.Fatal("on by default")
	}
	if s, why := build(t, map[string]string{"SHOP_WALLET": "live"}); s != nil || why == "" {
		t.Fatal("live accepted")
	}
	has := func(s *Storefront) bool {
		for _, x := range s.Specs() {
			if x.Name == "publish_storefront" {
				return true
			}
		}
		return false
	}
	if s, why := build(t, nil); s == nil || !has(s) {
		t.Fatal("publishing should be on", why)
	}
	for k, v := range map[string]string{"STOREFRONT_SECRET_ACCESS_KEY": "", "STOREFRONT_ACCOUNT_ID": "x", "STOREFRONT_BUCKET": "a/b",
		"STOREFRONT_PUBLIC_URL": "http://store.example"} {
		s, _ := build(t, map[string]string{k: v})
		if s == nil || has(s) || !strings.Contains(s.Notes(), k) {
			t.Errorf("%s=%q must turn off publishing only, and say why", k, v)
		}
	}
	if shop.PrintProposalKind != printify.ProposalKind {
		t.Fatal("the store and the printify toolset disagree on the proposal's kind")
	}
}

func TestListUnlistAndPublish(t *testing.T) {
	s, _ := build(t, nil)
	l := &fakeLog{}
	s.UseLog(l)
	var page, auth string
	status := 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		page, auth = string(b), r.Header.Get("Authorization")
		if r.Method != "PUT" || r.URL.Path != "/store/index.html" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
		w.WriteHeader(status)
	}))
	defer srv.Close()
	s.bucket.endpoint = srv.URL
	// run calls a tool and logs a success, as the manager loop does.
	run := func(name string, args, limits map[string]any) (map[string]any, error) {
		res, err := s.Run(tools.Call{Name: name, Args: args, Limits: limits})
		out, _ := res.Output.(map[string]any)
		if err == nil {
			l.tool(name, out)
		}
		return out, err
	}
	as := l.decide(map[string]any{"kind": shop.PrintProposalKind, "title": `Tee <script>`, "description": "Soft & warm", "price_cents": 2500})
	ps := l.tool("printify_create_product", map[string]any{"authorization_seq": as, "product": map[string]any{"id": "prod1",
		"variants": []any{map[string]any{"id": 42, "title": "M"}}, "mockups": []any{map[string]any{"src": "https://images-api.printify.com/a.jpg"}}}})
	args := func(n float64) map[string]any {
		return map[string]any{"product_seq": float64(ps), "variant_id": 42.0, "max_supply": n}
	}
	for why, try := range map[string]func() (map[string]any, error){
		"no supply": func() (map[string]any, error) { return run("list_print_product", args(0), nil) },
		"over the limit": func() (map[string]any, error) {
			return run("list_print_product", args(6), map[string]any{"max_supply": 5.0})
		},
		"a malformed limit": func() (map[string]any, error) {
			return run("list_print_product", args(1), map[string]any{"max_supply": "x"})
		},
		"an unknown variant": func() (map[string]any, error) {
			return run("list_print_product", map[string]any{"product_seq": float64(ps), "variant_id": 43.0, "max_supply": 1.0}, nil)
		},
		"an unknown listing": func() (map[string]any, error) {
			return run("unlist_print_product", map[string]any{"listing_id": "print-9-9", "reason": "x"}, nil)
		},
	} {
		if _, err := try(); err == nil {
			t.Errorf("%s must be refused", why)
		}
	}
	out, err := run("list_print_product", args(5), map[string]any{"max_supply": 5.0})
	if err != nil || out["price_cents"] != int64(2500) || out["checkout"] != fmt.Sprintf("https://office.example/shop/checkout?product=print-%d-42", ps) {
		t.Fatalf("%v %v", out, err)
	}
	id := out["listing_id"].(string)

	out, err = run("publish_storefront", map[string]any{"copy": "## Hello\n<b>Not bold</b>"}, nil)
	if err != nil || out["url"] != "https://store.example/index.html" || out["closed"] != false {
		t.Fatalf("%v %v", out, err)
	}
	for _, want := range []string{"<h2>Hello</h2>", "&lt;b&gt;Not bold", "Tee &lt;script&gt; (M)", "Soft &amp; warm", "25.00 test USDC",
		"https://office.example/shop/checkout?product=" + id, `src="https://images-api.printify.com/a.jpg"`, "AI agents"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page has no %q:\n%s", want, page)
		}
	}
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=id/") || strings.Contains(fmt.Sprint(out, auth, s.read()), "topsecret") {
		t.Fatal(auth)
	}
	status = 403
	if _, err := run("publish_storefront", map[string]any{"copy": "x"}, nil); err == nil {
		t.Fatal("a refused upload must fail")
	}
	status = 200
	if _, err := run("unlist_print_product", map[string]any{"listing_id": id, "reason": "out of season"}, nil); err != nil {
		t.Fatal(err)
	}
	if out, err = run("publish_storefront", map[string]any{"copy": "x"}, nil); err != nil || out["closed"] != true || !strings.Contains(page, "closed for now") {
		t.Fatalf("%v %v", out, err)
	}
	run("list_print_product", args(5), nil)
	l.decide(map[string]any{"kind": shop.StoreKind, "open": false})
	if out, err = run("publish_storefront", map[string]any{"copy": "x"}, nil); err != nil || out["closed"] != true || strings.Contains(page, id) {
		t.Fatalf("a closed store must not offer products: %v %v", out, err)
	}
}

func TestResolve(t *testing.T) {
	s, _ := build(t, nil)
	l := &fakeLog{}
	s.UseLog(l)
	const id = "0123456789abcdef"
	resolve := func(resolution string) error {
		res, err := s.Run(tools.Call{Name: "resolve_store_order", Args: map[string]any{"order_id": id, "resolution": resolution, "note": "done"}})
		if err == nil {
			l.tool("resolve_store_order", res.Output)
		}
		return err
	}
	if resolve("refunded") == nil {
		t.Fatal("an unknown order")
	}
	is := l.add(map[string]any{"kind": "intent", "action": shop.OrderAction, "role": "service",
		"input": map[string]any{"order_id": id, "product": map[string]any{"kind": shop.PrintKind, "id": "print-1-42"}}})
	if resolve("refunded") == nil {
		t.Fatal("an order waiting for payment has nothing to resolve")
	}
	rs := l.add(map[string]any{"kind": "result", "action": shop.OrderAction, "role": "service", "outcome": "success",
		"refers_to": map[string]any{"seq": is}, "output": map[string]any{"paid": true, "payment": map[string]any{"transfers": []any{"0xpayer"}}}})
	if err := resolve("retry"); err == nil || !strings.Contains(err.Error(), "nothing to resolve") {
		t.Fatal("the office places a paid order by itself", err)
	}
	ps := l.add(map[string]any{"kind": "intent", "action": shop.PrintAction, "role": "service",
		"refers_to": map[string]any{"seq": rs}, "input": map[string]any{"order_id": id}})
	l.add(map[string]any{"kind": "result", "action": shop.PrintAction, "role": "service", "outcome": "failure",
		"refers_to": map[string]any{"seq": ps}, "output": map[string]any{"order_id": id, "needs": shop.NeedsRefund}})
	need := s.read()["needs_a_person"].([]any)
	if len(need) != 1 || need[0].(map[string]any)["paid_seq"] != rs || strings.Contains(fmt.Sprint(need), "0xpayer") {
		t.Fatalf("%v", need)
	}
	if resolve("forgotten") == nil {
		t.Fatal("an unknown resolution")
	}
	if err := resolve("refunded"); err != nil {
		t.Fatal(err)
	}
	if st := s.read(); len(st["needs_a_person"].([]any)) != 0 || fmt.Sprint(st["orders"]) != "map[resolved:1]" {
		t.Fatalf("%v", st)
	}
	// Refunded, then printed: possible, but only by saying so twice.
	if err := resolve("retry"); err == nil || !strings.Contains(err.Error(), "reopen it first") {
		t.Fatal("a settled order was sent to print again", err)
	}
	if err := resolve("reopen"); err != nil || len(s.read()["needs_a_person"].([]any)) != 1 {
		t.Fatal(err, s.read())
	}
	if resolve("reopen") == nil {
		t.Fatal("an open order has nothing to reopen")
	}
	if err := resolve("retry"); err != nil || fmt.Sprint(s.read()["orders"]) != "map[paid:1]" {
		t.Fatal(err, s.read()["orders"])
	}
}

// The two examples in AWS's "Authenticating Requests: Using the Authorization Header" for S3.
func TestSignMatchesAWSExamples(t *testing.T) {
	at := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		method, path, body, want string
		headers                  map[string]string
	}{
		{"PUT", "/test%24file.text", "Welcome to Amazon S3.", "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd",
			map[string]string{"Date": "Fri, 24 May 2013 00:00:00 GMT", "X-Amz-Storage-Class": "REDUCED_REDUNDANCY"}},
		{"GET", "/test.txt", "", "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
			map[string]string{"Range": "bytes=0-9"}},
	} {
		req, _ := http.NewRequest(tc.method, "https://examplebucket.s3.amazonaws.com"+tc.path, nil)
		for k, v := range tc.headers {
			req.Header.Set(k, v)
		}
		sign(req, []byte(tc.body), "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "us-east-1", at)
		if got := req.Header.Get("Authorization"); !strings.HasSuffix(got, "Signature="+tc.want) {
			t.Errorf("%s %s: %s", tc.method, tc.path, got)
		}
	}
}
