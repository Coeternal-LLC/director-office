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
