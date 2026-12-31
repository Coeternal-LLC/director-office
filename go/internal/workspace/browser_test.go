package workspace

import (
	"context"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
)

func chrome(t *testing.T) renderer {
	t.Helper()
	node, chrome := os.Getenv("OFFICE_TEST_NODE"), os.Getenv("OFFICE_TEST_CHROME")
	if node == "" || chrome == "" {
		t.Skip("set OFFICE_TEST_NODE and OFFICE_TEST_CHROME to run offline Chromium")
	}
	return renderer{node, chrome}
}

func html(doc string) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/html; charset=utf-8"}}, Body: io.NopCloser(strings.NewReader(doc))}, nil
}
func TestChromiumPageAndLink(t *testing.T) {
	x := page{origin: origin{"book.example.test", "192.0.2.1"}, Path: "/index", Button: "link", Follow: "/catalog", Screenshot: true}
	j := testJob("browse", x)
	j.Credential = ""
	hits := 0
	w := fixture(j, func(r *http.Request) (*http.Response, error) {
		hits++
		if r.Host != x.Host || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Method != "GET" {
			t.Fatal("wrong read")
		}
		switch r.URL.Path {
		case "/index":
			return html(`<a href="/catalog" id="link">Read</a>`)
		case "/catalog":
			return html(`<script>document.body.innerText="changed"</script><p>Public catalog</p>`)
		default:
			t.Fatal("unapproved destination")
			return nil, nil
		}
	})
	w.renderer = chrome(t)
	out, e := new(control).run(w, "reserve")
	r := obj(out["receipt"])
	if e != nil || hits != 2 || r["text"] != "Public catalog" || len(str(r["png"])) < 500 {
		t.Fatal(e, hits, out["state"])
	}
	x.Alias = "catalog"
	x.Disclosure = hash("wrong")
	x.Screenshot = false
	x.Button = ""
	x.Follow = ""
	x.Path = "/catalog"
	j.Operation = "observe-public"
	j.Args = args(x)
	w.Jobs["trial"] = j
	out, e = new(control).run(w, "reserve")
	if e != nil || out["state"] != "unknown" {
		t.Fatal("published changed text", e)
	}
	x.Disclosure = hash("Public catalog")
	j.Args = args(x)
	w.Jobs["trial"] = j
	out, e = new(control).run(w, "reserve")
	if e != nil || obj(out["receipt"])["excerpt"] != "Public catalog" {
		t.Fatal("missing observation", e)
	}
}
func TestChromiumRejectsHiddenControls(t *testing.T) {
	r := chrome(t)
	if _, e := r.run(context.Background(), "https://book.example.test/", []byte(`<form method="POST"><input type="hidden" name="extra"><input id="field" name="field"><button id="ok">ok</button></form>`), object{"operation": "submit", "fields": object{"field": "value"}, "button": "ok"}); e == nil {
		t.Fatal("accepted unknown field")
	}
}
