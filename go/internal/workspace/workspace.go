// Package workspace compiles private, operator-installed jobs to one exact
// Office action apiece. A caller supplies an alias, never a URL or credential.
// The Rust core owns authority, replay prevention and cumulative reservations.
package workspace

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/Coeternal-LLC/director-office/go/internal/action"
	"github.com/Coeternal-LLC/director-office/go/internal/collect"
	"github.com/Coeternal-LLC/director-office/go/internal/core"
	"github.com/Coeternal-LLC/director-office/go/internal/dstack"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

type object = map[string]any

var (
	invalid   = errors.New("invalid or unavailable workspace job")
	uncertain = errors.New("workspace effect unconfirmed")
	label     = regexp.MustCompile("^[a-z][a-z0-9-]{0,60}$")
	opaque    = regexp.MustCompile("^[A-Za-z0-9_-]{1,96}$")
	digest    = regexp.MustCompile("^[0-9a-f]{64}$")
	dns       = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$`)
)

func hash(s string) string { d := sha256.Sum256([]byte(s)); return hex.EncodeToString(d[:]) }
func obj(x any) object     { v, _ := x.(object); return v }
func str(x any) string     { v, _ := x.(string); return v }
func array(x any) []any    { a, _ := x.([]any); return a }
func host(s string) bool   { return len(s) <= 253 && dns.MatchString(s) }
func parse(b []byte, dst any) error {
	if !utf8.Valid(b) {
		return invalid
	}
	raw, err := jcs.Canonicalize(b)
	if err != nil {
		return invalid
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil {
		return invalid
	}
	// Reject case-insensitive aliases and omitted/present ambiguity too.
	round, err := json.Marshal(dst)
	if err != nil {
		return invalid
	}
	round, err = jcs.Canonicalize(round)
	if err != nil || !bytes.Equal(raw, round) {
		return invalid
	}
	return nil
}

type config struct {
	Jobs    map[string]job    `json:"jobs"`
	Secrets map[string]string `json:"secrets,omitempty"`
}
type job struct {
	Account    string          `json:"account"`
	Operation  string          `json:"operation"`
	Credential string          `json:"credential,omitempty"`
	Review     string          `json:"review_sha256"`
	Expires    int64           `json:"expires"`
	AsOf       int64           `json:"observation_at,omitempty"`
	Maximum    int64           `json:"maximum_cents,omitempty"`
	Args       json.RawMessage `json:"args"`
}
type broker struct {
	config
	renderer
	derive              func(string, string) ([]byte, error)
	info                func() (map[string]any, error)
	client              *http.Client
	sitesPin            string
	current             func() bool
	switchDir, routeKey string
}
type execute func(*session) (any, error)
type session struct {
	*broker
	job
	ctx        context.Context
	id, secret string
	minimum    time.Duration
	dispatched bool
	closing    *cleanupTarget
}

func readConfig(path string) ([]byte, error) {
	file, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, invalid
	}
	defer file.Close()
	fi, err := file.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 || fi.Size() > 16<<20 {
		return nil, invalid
	}
	b, err := io.ReadAll(io.LimitReader(file, 16<<20+1))
	if err != nil || int64(len(b)) != fi.Size() {
		return nil, invalid
	}
	return b, nil
}

func New(env func(string) string, _ *core.Client) (action.Handler, error) {
	path := env("OFFICE_WORKSPACE_FILE")
	if path == "" {
		return nil, nil
	}
	if !filepath.IsAbs(path) {
		return nil, invalid
	}
	b, err := readConfig(path)
	if err != nil {
		return nil, err
	}
	installed := sha256.Sum256(b)
	defer clear(b)
	w := &broker{sitesPin: collect.SitesAccountSHA256, client: &http.Client{
		Transport: &http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 32768},
		Timeout:   requestTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	w.current = func() bool {
		raw, e := readConfig(path)
		defer clear(raw)
		return e == nil && sha256.Sum256(raw) == installed
	}
	if parse(b, &w.config) != nil || len(w.Jobs) == 0 {
		return nil, invalid
	}
	w.switchDir, w.routeKey = env("OFFICE_WORKSPACE_CLIENT_DIR"), env("DIRECTOR_ROUTE_AUTHORITY")
	w.renderer = renderer{env("OFFICE_WORKSPACE_NODE"), env("OFFICE_WORKSPACE_CHROME")}
	dc := dstack.New(dstack.DefaultSocket)
	w.derive = dc.GetKey
	w.info = dc.Info
	for name, j := range w.Jobs {
		if !label.MatchString(name) {
			return nil, invalid
		}
		if _, _, err = w.compile(j); err != nil {
			return nil, invalid
		}
	}
	return w.handle, nil
}

func (w *broker) handle(ctx context.Context, raw json.RawMessage, run action.Run) (any, error) {
	var req struct {
		Task string `json:"task"`
	}
	if parse(raw, &req) != nil || !label.MatchString(req.Task) {
		return nil, invalid
	}
	j := w.Jobs[req.Task]
	p, send, err := w.compile(j)
	if err != nil || w.current != nil && !w.current() || time.Now().Unix() >= j.Expires || time.Now().Unix() < j.AsOf {
		return nil, invalid
	}
	var urgent bool
	out, err := run(p, func(id string) (any, error) {
		s := session{broker: w, job: j, ctx: ctx, id: id, secret: w.Secrets[j.Credential]}
		receipt, e := send(&s)
		urgent = e != nil && obj(receipt)["urgent"] != nil
		return receipt, e
	})
	// The archive gets the private recovery reference, but callers only
	// need to know that intervention cannot wait for the next audit.
	if result := obj(out); urgent && result != nil {
		result["urgent"] = true
	}
	return out, err
}

// A new write without a deliberate, semantic replay key is disabled.
// Only observations can request another sample for a distinct timestamp.
func (w *broker) compile(j job) (action.Plan, execute, error) {
	p, send, e := w.plan(j)
	if e != nil {
		return p, nil, e
	}
	switch j.Operation {
	case "confirm-mail", "confirm-domain", "confirm-client", "status", "traffic", "certificate", "search", "registration", "quote", "prepaid-quote", "browse", "observe-public", "observe-account", "session", "check-key", "card-status", "siwe-nonce":
		if j.AsOf < 0 || j.AsOf >= j.Expires {
			return p, nil, invalid
		}
		p.Key = fingerprint([]any{"sample", j.Account, j.Operation, j.Args, j.AsOf})
	default:
		if j.AsOf != 0 || !digest.MatchString(p.Key) {
			return p, nil, invalid
		}
	}
	return p, send, nil
}

func (w *broker) plan(j job) (action.Plan, execute, error) {
	p := action.Plan{Company: "spirit", Account: j.Account, Operation: j.Operation, Amount: j.Maximum}
	if !host(j.Account) && !opaque.MatchString(j.Account) || !label.MatchString(j.Operation) || !digest.MatchString(j.Review) || j.Maximum < 0 || j.Maximum >= 1<<53 || j.Expires <= 0 || j.Expires >= 1<<53 {
		return p, nil, invalid
	}
	if j.Maximum > 0 {
		p.Unit = "usd_cent"
	}
	payload := object{"job": j}
	if j.Credential != "" {
		key := w.Secrets[j.Credential]
		if !label.MatchString(j.Credential) || len(key) < 16 || len(key) > 4096 || strings.ContainsAny(key, " \r\n\t") {
			return p, nil, invalid
		}
		payload["credential_sha256"] = hash(key)
	}
	p.Payload = payload
	switch j.Operation {
	case "switch-mail", "confirm-mail", "switch-domain", "confirm-domain":
		return switchSite(j, p, w)
	case "switch-client", "confirm-client":
		return switchClient(j, p, w)
	}
	if hash(j.Account) == w.sitesPin && j.Credential != "" {
		return sitePlan(j, p)
	}
	return otherPlan(j, p, w)
}

const (
	requestTimeout = 25 * time.Second
	cleanupTimeout = 15 * time.Second
	openingWindow  = 2*requestTimeout + cleanupTimeout + 5*time.Second
)

// A disconnected caller need not strand a card or session. The ticket,
// expiry, installed config and live stop still apply to each cleanup request.
type cleanupTarget struct {
	endpoint, credential string
	written, done        bool
}

func (s session) cleanup(endpoint, credential string) (*session, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(s.ctx), cleanupTimeout)
	s.ctx = ctx
	s.minimum = 0
	s.closing = &cleanupTarget{endpoint: endpoint, credential: credential}
	// Preserve time for readback even when the closing write times out.
	b, client := *s.broker, *s.client
	client.Timeout = cleanupTimeout / 2
	b.client = &client
	s.broker = &b
	return &s, cancel
}

// Only this callback's activated instrument or issued session can use the
// original reservation after an unrelated append. One closing write, then
// one readback even if the provider lost the write response.
func (s *session) checkHTTP(method, address, auth string, data []byte) error {
	t := s.closing
	if t == nil {
		return s.check()
	}
	if !s.dispatched || auth == "" || auth != t.credential || t.done || t.written != (method == "GET") ||
		time.Now().Unix() >= s.Expires || s.current != nil && !s.current() {
		return invalid
	}
	var allowed bool
	switch s.Operation {
	case "checkout":
		allowed = address == t.endpoint && strings.HasPrefix(address, "https://api.lithic.com/v1/cards/") &&
			(method == "PATCH" && string(data) == `{"state":"CLOSED"}` || method == "GET" && len(data) == 0)
	case "siwe":
		allowed = len(data) == 0 && strings.HasPrefix(auth, "__Host-siwe=") &&
			(method == "POST" && address == t.endpoint+"/siwe/logout" || method == "GET" && address == t.endpoint+"/siwe/session")
	}
	if !allowed {
		return invalid
	}
	if err := action.CheckCleanup(s.ctx, s.id); err != nil {
		return err
	}
	t.done, t.written = t.written, true
	return nil
}

func (s *session) check() error {
	if time.Now().Unix() >= s.Expires || s.current != nil && !s.current() {
		return invalid
	}
	if err := action.Check(s.ctx, s.id); err != nil {
		return err
	}
	if s.minimum > 0 {
		// Check immediately before dispatch, after the writer has rechecked
		// permission. Both the job and the signed core lease must cover
		// the remaining requests and cleanup.
		until := time.Unix(min(s.Expires, action.Expiry(s.ctx)), 0)
		if d, ok := s.ctx.Deadline(); ok && d.Before(until) {
			until = d
		}
		if time.Until(until) < s.minimum {
			return invalid
		}
	}
	return nil
}

// No redirects, ambient proxy, authentication retries, error bodies or raw
// request URLs. Every remote exchange rechecks the live reservation.
func (s *session) request(method, address, credential, content string, data []byte) ([]byte, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.User != nil || !host(u.Host) || u.Fragment != "" {
		return nil, invalid
	}
	r, err := http.NewRequestWithContext(s.ctx, method, address, bytes.NewReader(data))
	if err != nil {
		return nil, invalid
	}
	if credential != "" {
		if u.Host == "api.lithic.com" {
			r.Header.Set("Authorization", credential)
			if method == "POST" {
				r.Header.Set("Idempotency-Key", s.id[:32])
			}
		} else {
			r.Header.Set("Authorization", "Bearer "+credential)
		}
	}
	if content != "" {
		r.Header.Set("Content-Type", content)
	}
	if err = s.checkHTTP(method, address, credential, data); err != nil {
		return nil, err
	}
	s.dispatched = true
	res, err := s.client.Do(r)
	if err != nil {
		return nil, uncertain
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode > 202 || strings.Contains(res.Header.Get("Link"), `rel="next"`) || res.Header.Get("X-Next-Page") != "" || len(res.Header.Values("Set-Cookie")) > 0 || res.Header.Get("Content-Encoding") != "" {
		return nil, uncertain
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 2<<20+1))
	if err != nil || len(b) > 2<<20 {
		return nil, uncertain
	}
	return b, nil
}

func (s *session) json(method, address, key string, data any) (object, error) {
	var b []byte
	var err error
	if data != nil {
		b, err = json.Marshal(data)
		if err != nil {
			return nil, invalid
		}
	}
	b, err = s.request(method, address, key, "application/json", b)
	if err != nil {
		return nil, err
	}
	v, err := jcs.Decode(b)
	if err != nil || obj(v) == nil {
		return nil, uncertain
	}
	return obj(v), nil
}
