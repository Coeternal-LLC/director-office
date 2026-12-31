// Package feed reads the company log from a running office's /entries endpoint.
package feed

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strconv"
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
	until, limit := -1, page
	for {
		url := fmt.Sprintf("%s/entries?from=%d&limit=%d", base, from+len(out), limit)
		r, err := hc.Get(url)
		// Retry this read only. A saturated Office releases stalled readers
		// after ten seconds. Bound the total backoff at fifteen seconds.
		for delay := time.Second; err == nil && r.StatusCode == http.StatusServiceUnavailable && delay <= 8*time.Second; delay *= 2 {
			r.Body.Close()
			time.Sleep(delay)
			r, err = hc.Get(url)
		}
		if err != nil {
			return nil, err
		}
		// Old services use row counts only. New pages also have a byte cap.
		const maxPage = 64 << 20
		body, err := io.ReadAll(io.LimitReader(r.Body, maxPage+1))
		r.Body.Close()
		if err != nil && r.StatusCode == http.StatusOK && limit > 1 {
			// Discard the entire interrupted response and retry the same
			// cursor with fewer entries. Never advance over partial JSONL.
			limit = max(1, limit/4)
			continue
		}
		if err != nil {
			return nil, err
		}
		if r.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("entries HTTP %d", r.StatusCode)
		}
		if len(body) > maxPage {
			return nil, fmt.Errorf("oversized journal page")
		}
		got, err := entry.ReadJSONL(bytes.NewReader(body))
		if err != nil {
			return nil, fmt.Errorf("journal page: %w", err)
		}
		if hdr := r.Header.Get("X-Entry-Count"); hdr != "" || until >= 0 {
			total, err := strconv.Atoi(hdr)
			at := from + len(out)
			if err != nil || total < until || len(got) > limit || total < at+len(got) || len(got) == 0 && total > at {
				return nil, fmt.Errorf("inconsistent journal page")
			}
			if until < 0 {
				until = total
			}
			out = append(out, got[:min(len(got), until-at)]...)
			if from+len(out) == until {
				return out, nil
			}
			continue
		}
		out = append(out, got...)
		if len(got) < limit {
			return out, nil
		}
	}
}
