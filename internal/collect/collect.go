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
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/Coeternal-LLC/director-office/internal/entry"
)

// MaxBody is the most of a response kept; a longer one is cut and marked truncated.
const MaxBody = 8 << 20

// Response is one fetch and its evidence.
type Response struct {
	Body     []byte
	Evidence map[string]any // public: endpoint, time, status, TLS chain, response hash and size
}

// Get fetches url with the given headers. Header values are never recorded, only their names.
func Get(hc *http.Client, rawURL string, header http.Header) (*Response, error) {
	if hc == nil {
		hc = &http.Client{Timeout: time.Minute}
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	for k, vs := range header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set("User-Agent", "coeternal-director-office")
	started := entry.Now()
	r, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
	if err != nil {
		return nil, err
	}
	truncated := len(body) > MaxBody
	if truncated {
		body = body[:MaxBody]
	}
	sum := sha256.Sum256(body)
	u, _ := url.Parse(rawURL)
	endpoint := u.Scheme + "://" + u.Host + u.Path // query strings can carry ids; kept in the private file
	var names []any
	for k := range header {
		names = append(names, k)
	}
	ev := map[string]any{"endpoint": endpoint, "method": "GET", "started_at": started, "finished_at": entry.Now(),
		"http_status": float64(r.StatusCode), "response_sha256": hex.EncodeToString(sum[:]),
		"response_bytes": float64(len(body)), "truncated": truncated, "request_header_names": names,
		"tls": TLSEvidence(r.TLS)}
	return &Response{Body: body, Evidence: ev}, nil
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
	Source    string
	System    string // e.g. "Increase sandbox"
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

// CertainOK says whether a response was a 2xx.
func CertainOK(r *Response) bool {
	s, _ := entry.Int(r.Evidence["http_status"])
	return s >= 200 && s < 300
}

// Errorf wraps a failed fetch for a summary.
func Errorf(r *Response) error {
	return fmt.Errorf("HTTP %v from %v", r.Evidence["http_status"], r.Evidence["endpoint"])
}
