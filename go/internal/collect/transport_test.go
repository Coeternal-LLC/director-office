package collect

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

type trip func(*http.Request) (*http.Response, error)

func (f trip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func reply(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}
}
func redirect(location string) *http.Response {
	r := reply(http.StatusFound, "")
	r.Header.Set("Location", location)
	return r
}

func TestTemporaryLogRedirectsNeverRestoreCredentials(t *testing.T) {
	const base = "https://api.github.com/repos/demo/shop/actions/runs/42/logs"
	jar, _ := cookiejar.New(nil)
	blob, _ := url.Parse("https://store.blob.core.windows.net")
	jar.SetCookies(blob, []*http.Cookie{{Name: "cookie", Value: "private-cookie"}})
	locations := []string{
		base + "?private-original", base + "?private-same",
		blob.String() + "/artifact?private-blob",
		"https://objects.githubusercontent.com/private-artifact?private-content",
		"https://api.github.com/final",
	}
	n := 0
	hc := &http.Client{Jar: jar, Transport: trip(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != locations[n] || r.Header.Get("Referer") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("Accept-Encoding") != "gzip" {
			t.Fatal("unexpected hop or ambient request header")
		}
		for _, k := range []string{"Authorization", "X-API-Key", "Accept"} {
			if (r.Header.Get(k) != "") != (n < 2) {
				t.Fatalf("header %s at hop %d", k, n)
			}
		}
		n++
		if n == len(locations) {
			return reply(200, "PK archive"), nil
		}
		return redirect(locations[n]), nil
	})}
	r, err := Get(hc, locations[0], http.Header{"Authorization": {"Bearer private-token"}, "X-API-Key": {"private-key"}, "Accept": {"application/json"}})
	if err != nil || n != len(locations) || !CertainOK(r) || r.Evidence["endpoint"] != base || bytes.Contains(mustJSON(t, r.Evidence), []byte("private-")) {
		t.Fatal("redirect failure or credential in evidence")
	}
}

func TestRejectRedirectsBeforeLeavingOrigin(t *testing.T) {
	for _, loc := range []string{
		"https://example.test/private-link", "https://api.github.com.evil.test/private-link",
		"https://example.github.com:8443/private-link", "https://api.github.com@other.test/private-link",
		"http://store.blob.core.windows.net/private-link", "https://api.github.com/elsewhere#private-link",
		"https://api.github.com/%xy?private-link",
	} {
		hops := 0
		hc := &http.Client{Transport: trip(func(*http.Request) (*http.Response, error) { hops++; return redirect(loc), nil })}
		_, err := Get(hc, "https://api.github.com/repos/o/r/actions/runs/42/logs", nil)
		if hops != 1 || err == nil || strings.Contains(err.Error(), "private-link") {
			t.Fatal("unsafe redirect or raw error")
		}
	}
	for _, start := range []string{"https://api.github.com/repos/o/r/keys", "https://api.other.test/repos/o/r/actions/runs/1/logs"} {
		hops := 0
		hc := &http.Client{Transport: trip(func(*http.Request) (*http.Response, error) {
			hops++
			return redirect("https://objects.githubusercontent.com/link"), nil
		})}
		if _, err := Get(hc, start, nil); hops != 1 || err == nil {
			t.Fatal("unexpected host or path could follow signed URL")
		}
	}
	hops := 0
	hc := &http.Client{Transport: trip(func(*http.Request) (*http.Response, error) { hops++; return redirect("/same"), nil })}
	if _, err := Get(hc, "https://api.github.com/same", nil); hops != 10 || err == nil {
		t.Fatal("redirect limit ignored")
	}
	hc.Transport = trip(func(r *http.Request) (*http.Response, error) {
		return nil, errors.New("connection failed: " + r.URL.String())
	})
	if _, err := Get(hc, "https://api.github.com/keys?private-query", nil); err == nil || strings.Contains(err.Error(), "private-query") {
		t.Fatal("raw underlying URL error")
	}
}

func TestPortChangeBlockedWithTLS(t *testing.T) {
	outside := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("cross-port follow") }))
	defer outside.Close()
	inside := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "fixture" {
			t.Error("missing first-hop credential")
		}
		http.Redirect(w, r, outside.URL+"/after", 307)
	}))
	defer inside.Close()
	if _, err := Get(inside.Client(), inside.URL+"/before", http.Header{"X-API-Key": {"fixture"}}); err == nil {
		t.Fatal("port change followed")
	}
}

func compressed(t *testing.T, data []byte, extra int) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Extra = make([]byte, extra)
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestDecodedLimitAndRetainedHash(t *testing.T) {
	data := bytes.Repeat([]byte{'a'}, MaxBody+1)
	sum := sha256.Sum256(data[:MaxBody])
	for _, kind := range []string{"identity", "gzip"} {
		wire := data
		if kind == "gzip" {
			wire = compressed(t, data, 0)
		}
		hc := &http.Client{Transport: trip(func(*http.Request) (*http.Response, error) {
			r := reply(200, "")
			r.Body = io.NopCloser(bytes.NewReader(wire))
			r.Header.Set("Content-Encoding", kind)
			return r, nil
		})}
		r, err := Get(hc, "https://vendor.test/records", nil)
		if err != nil || CertainOK(r) || len(r.Body) != MaxBody || r.Evidence["truncated"] != true || r.Evidence["response_bytes"] != float64(MaxBody) ||
			r.Evidence["response_sha256"] != hex.EncodeToString(sum[:]) {
			t.Fatal("incorrect truncation or digest")
		}
	}
}
func TestWireLimitAndBrokenGzip(t *testing.T) {
	// Many empty members with large optional headers are tiny after decoding.
	member := compressed(t, nil, 65535)
	for _, body := range [][]byte{member[:len(member)-1], bytes.Repeat(member, 257)} {
		raw := bytes.NewReader(body)
		r := reply(200, "")
		r.Body = io.NopCloser(raw)
		r.Header.Set("Content-Encoding", "gzip")
		if _, _, err := responseBody(r); err == nil || len(body)-raw.Len() > 2*MaxBody+1 {
			t.Fatal("bad or oversized gzip accepted")
		}
	}
}
