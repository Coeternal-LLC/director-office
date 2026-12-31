// Package collect fetches records from the company's vendors, from inside the office, as evidence.
//
// Each fetch is made over TLS by attested code, so its record says: this code, running in this
// TEE, asked this endpoint over a connection whose server presented this certificate chain, and
// got this status and a response with this hash. That is not a signature by the vendor (TLS does
// not sign what a server sends), but it binds the response to a vendor's certificate as strongly
// as any client can short of the vendor signing. The response body goes into the entry's private
// file, since vendor records name customers and accounts; the entry carries its hash and a short
// summary that names no one.
//
// Each source also says what its API does not show (Gaps), so what the record cannot cover is
// written down too.
package collect

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

// MaxBody is the most of a response kept; a longer one is cut and marked truncated.
const MaxBody = 8 << 20

// Response is one fetch and its evidence.
type Response struct {
	Body     []byte
	Evidence map[string]any // public: endpoint, time, status, TLS chain, response hash and size
}

// TLSEvidence describes the connection: version, cipher suite, and the server's certificate chain
// as presented (each certificate's sha256 over DER, subject, issuer and validity).
func TLSEvidence(cs *tls.ConnectionState) any {
	if cs == nil {
		return nil
	}
	var chain []any
	for _, c := range cs.PeerCertificates {
		sum := sha256.Sum256(c.Raw)
		chain = append(chain, map[string]any{"sha256": hex.EncodeToString(sum[:]), "subject": c.Subject.String(),
			"issuer": c.Issuer.String(), "not_before": c.NotBefore.UTC().Format(time.RFC3339),
			"not_after": c.NotAfter.UTC().Format(time.RFC3339)})
	}
	return map[string]any{"version": tls.VersionName(cs.Version), "cipher_suite": tls.CipherSuiteName(cs.CipherSuite),
		"server_name": cs.ServerName, "chain": chain}
}

// Record is what one collection run produces for one source: the fetches, a summary that names
// no one, and the cursor to start from next time.
type Record struct {
	budget    *readBudget
	Issues    []string // non-fatal coverage gaps, even where some evidence was collected
	Source    string
	System    string // e.g. "OpenRouter"
	Responses []*Response
	Summary   map[string]any
	Cursor    any // where the next run starts; recorded in the entry so the office can resume
}

// Source is one kind of vendor record.
type Source interface {
	Name() string
	System() string
	Host() string
	// Gaps lists what this source's API does not show, so the record says what it cannot cover.
	Gaps() []string
	// Collect fetches what is new since cursor (nil: from the start, or a recent window).
	Collect(cursor any) (*Record, error)
}

// CertainOK requires a complete 2xx response.
func CertainOK(r *Response) bool {
	s, _ := entry.Int(r.Evidence["http_status"])
	return s >= 200 && s < 300 && r.Evidence["truncated"] == false
}

// Errorf wraps a failed fetch for a summary.
func Errorf(r *Response) error {
	if r.Evidence["truncated"] != false {
		return errors.New("truncated response")
	}
	return fmt.Errorf("HTTP %v from %v", r.Evidence["http_status"], r.Evidence["endpoint"])
}

// A collection shares one network deadline and a start budget. The last
// response can add up to MaxBody retained bytes. Never discard it to fit.
type readBudget struct {
	deadline        time.Time
	requests, bytes int
}

func (r *Record) limit(n, size int, timeout time.Duration) {
	r.budget = &readBudget{time.Now().Add(timeout), n, size}
}

var exhausted = errors.New("vendor collection budget reached")

// Archive every observed HTTP response, even when its status or contents
// prevent advancing the cursor.
func (rec *Record) fetch(client *http.Client, target string, headers http.Header) (*Response, error) {
	if b := rec.budget; b != nil {
		left := time.Until(b.deadline)
		if b.requests < 1 || b.bytes < 1 || left <= 0 {
			return nil, exhausted
		}
		b.requests--
		c := http.Client{Timeout: left}
		if client != nil {
			c.Transport, c.CheckRedirect = client.Transport, client.CheckRedirect
			if client.Timeout > 0 && client.Timeout < left {
				c.Timeout = client.Timeout
			}
		}
		client = &c
	}
	r, err := Get(client, target, headers)
	if err != nil {
		return nil, err
	}
	rec.Responses = append(rec.Responses, r)
	if rec.budget != nil {
		rec.budget.bytes -= len(r.Body)
	}
	if !CertainOK(r) {
		return r, Errorf(r)
	}
	return r, nil
}

func (r *Response) data() any {
	if !utf8.Valid(r.Body) {
		return nil
	}
	v, err := jcs.Decode(r.Body)
	if err != nil {
		return nil
	}
	return v
}

func object(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func fields(m map[string]any, keys ...string) map[string]any {
	out := make(map[string]any, len(keys))
	for _, key := range keys {
		out[key] = m[key]
	}
	return out
}

func isString(v any) bool { _, ok := v.(string); return ok }
