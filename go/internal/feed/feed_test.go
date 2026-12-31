package feed

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestShortPagesStopAtFirstHead(t *testing.T) {
	for _, gap := range []bool{false, true} {
		calls := 0
		peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			at := calls
			calls++
			w.Header().Set("X-Entry-Count", fmt.Sprint(3+at))
			if gap && at == 1 {
				return
			}
			fmt.Fprintf(w, "{\"seq\":%d}\n", at)
		}))
		rows, err := Fetch(peer.URL, 0)
		peer.Close()
		if gap != (err != nil) || !gap && (len(rows) != 3 || calls != 3) {
			t.Fatal(gap, calls, len(rows), err)
		}
	}
}

func TestRetryBusyPage(t *testing.T) {
	calls := 0
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("X-Entry-Count", "3")
		fmt.Fprintln(w, "{\"seq\":2}")
	}))
	defer peer.Close()
	got, err := Fetch(peer.URL, 2)
	if err != nil || len(got) != 1 || calls != 2 {
		t.Fatal(got, err, calls)
	}
}

func TestInterruptedPageRestartsAtSameCursor(t *testing.T) {
	calls := 0
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls > 2 {
			t.Error("extra attempt")
			w.WriteHeader(400)
			return
		}
		q := r.URL.Query()
		if q.Get("from") != "2" || q.Get("limit") != []string{"1000", "250"}[calls-1] {
			t.Error(q)
		}
		if calls == 1 {
			w.Header().Set("Content-Length", "100")
		}
		w.Header().Set("X-Entry-Count", "3")
		fmt.Fprintln(w, "{\"seq\":2}")
	}))
	defer peer.Close()
	got, err := Fetch(peer.URL, 2)
	if err != nil || len(got) != 1 || calls != 2 {
		t.Fatal(got, err, calls)
	}
}
