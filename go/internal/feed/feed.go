// Package feed reads the company log from a running office's /entries endpoint.
package feed

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
)

const page = 1000

// Fetch returns every entry from seq `from` on, paging through /entries.
func Fetch(base string, from int) ([]entry.Entry, error) {
	hc := &http.Client{Timeout: 2 * time.Minute}
	base = strings.TrimRight(base, "/")
	var out []entry.Entry
	for {
		url := fmt.Sprintf("%s/entries?from=%d&limit=%d", base, from+len(out), page)
		r, err := hc.Get(url)
		if err != nil {
			return nil, err
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<30))
		r.Body.Close()
		if err != nil {
			return nil, err
		}
		if r.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("GET %s: HTTP %d: %.200s", url, r.StatusCode, body)
		}
		got, err := entry.ReadJSONL(strings.NewReader(string(body)))
		if err != nil {
			return nil, fmt.Errorf("GET %s: %w", url, err)
		}
		out = append(out, got...)
		if len(got) < page {
			return out, nil
		}
	}
}
