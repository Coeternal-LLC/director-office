package merchant

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/action"

	"github.com/Coeternal-LLC/director-office/go/internal/printify"
)

func TestPrivateProduct(t *testing.T) {
	var sample bytes.Buffer
	if err := png.Encode(&sample, image.NewRGBA(image.Rect(0, 0, 10, 10))); err != nil {
		t.Fatal(err)
	}
	var creations, uploads, generations atomic.Int32
	var bad atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body object
		if r.Method == "POST" && json.NewDecoder(r.Body).Decode(&body) != nil {
			t.Error("invalid POST")
		}
		reply := func(v any) { _ = json.NewEncoder(w).Encode(v) }
		switch r.Method + " " + r.URL.Path {
		case "POST /images":
			generations.Add(1)
			if body["n"] != float64(1) || body["model"] != "local/example" || body["prompt"] != "test" || body["output_format"] != "png" {
				t.Error("changed generation")
			}
			if bad.Load() {
				reply(object{"data": []any{object{"url": "https://unused.test"}}})
				return
			}
			reply(object{"data": []any{object{"b64_json": base64.StdEncoding.EncodeToString(sample.Bytes())}}})
		case "GET /v1/catalog/blueprints.json":
			reply([]any{object{"id": 1, "brand": "Sample", "title": "Shirt", "model": "Test"}})
		case "POST /v1/uploads/images.json":
			uploads.Add(1)
			b, err := base64.StdEncoding.DecodeString(body["contents"].(string))
			if err != nil || body["file_name"] != hashBytes(b)+".png" {
				t.Error("art digest")
			}
			reply(object{"id": "art"})
		case "POST /v1/shops/12/products.json":
			creations.Add(1)
			variant := body["variants"].([]any)[0].(object)
			if variant["id"] != float64(11) || variant["price"] != float64(3200) || body["blueprint_id"] != float64(1) {
				t.Error("changed product")
			}
			reply(object{"id": "tee", "visible": false})
		case "GET /v1/shops/12/products/tee.json":
			reply(object{"id": "tee", "visible": false, "images": []any{object{"src": "https://images.test/a.png"}}})
		default:
			t.Errorf("unexpected route %s", r.URL.Path)
			w.WriteHeader(400)
		}
	}))
	defer server.Close()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"MERCHANT_ART_DIR": dir, "MERCHANT_ART_KEY": "synthetic", "MERCHANT_ART_MODEL": "local/example"}
	d, err := openStudio(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	d.url = server.URL + "/images"
	printer, _ := printify.New(server.URL, "local", "12")
	s := &service{studio: d, printer: printer}
	q := artRequest{Action: "generate", Nonce: "request", PublicPrompt: "test", Model: d.model}
	check := func(p action.Plan) bool { return p.Amount == 1 && p.Unit == "requests" && p.Account == q.Model }
	v, err := exercise(t, s, q, check, nil)
	if err != nil || v["state"] != "recorded" || generations.Load() != 1 {
		t.Fatal("missing design")
	}
	key := v["receipt"].(object)["design"].(string)
	get := func(req any, name string) any {
		t.Helper()
		v, e := exercise(t, s, req, nil, nil)
		if e != nil || v["state"] != name {
			t.Fatalf("unexpected state %v %v", v["state"], e)
		}
		return v["receipt"]
	}
	if get(artRequest{Action: "designs", Nonce: "list"}, "recorded").([]string)[0] != key {
		t.Fatal("studio list")
	}
	a := get(artRequest{Action: "preview", Nonce: "view", Design: key}, "recorded").(artwork)
	if hashBytes(a.PNG) != a.SHA {
		t.Fatal("preview integrity")
	}
	if len(get(search{Action: "catalog", Query: "shirt", Nonce: "search"}, "recorded").([]object)) != 1 {
		t.Fatal("catalog")
	}
	product := product{Action: "make_product", Design: key, Title: "Local test", Blueprint: 1, Variant: 11, Provider: 2, Price: 3200, Position: "front"}
	if get(product, "recorded").(object)["product_id"] != "tee" {
		t.Fatal("product creation")
	}
	if len(get(search{Action: "mockups", Product: "tee", Nonce: "read"}, "recorded").(object)["mockups"].([]string)) != 1 {
		t.Fatal("mockups")
	}
	if err := os.WriteFile(filepath.Join(dir, key+".json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	get(product, "unknown")
	if uploads.Load() != 1 || creations.Load() != 1 {
		t.Fatal("uploaded tampered bytes")
	}
	q.Nonce = "second"
	bad.Store(true)
	get(q, "unknown")
	q.Model = strings.ToUpper(q.Model)
	if _, err := exercise(t, s, q, nil, nil); err == nil || generations.Load() != 2 {
		t.Fatal("unapproved model")
	}
}
