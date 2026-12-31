package gateway

import (
	"bytes"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

// Inbound is implemented by the private Rust core bridge. A nil body means
// catalog. Only a canonical non-empty public JSON body can mean draft.
// The server must distinguish definitive 4xx refusals from RPC failures.
type Inbound interface {
	Ready(dispatch string) error
	Request(authorizationSeq int, managerBearer string, body []byte) (int, map[string]any, error)
	Outstanding() ([]int, error)
	Reconcile(intentSeq int) (map[string]any, error)
}

type Gateway struct {
	*Caddy
	core    Inbound
	server  *http.Server
	dir     string
	once    sync.Once
	stopped chan struct{}
}

// Serve starts intake only after the core has received the private dispatch
// socket. Recovery is a separate trusted action after startup attestation.
func (s *Settings) Serve(core Inbound) (*Gateway, error) {
	if core == nil {
		return nil, errConfig
	}
	dir, err := os.MkdirTemp("/tmp", "og-")
	if err != nil {
		return nil, errProxy
	}
	path := filepath.Join(dir, "gate.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		os.RemoveAll(dir)
		return nil, errProxy
	}
	if os.Chmod(path, 0600) != nil {
		l.Close()
		os.RemoveAll(dir)
		return nil, errProxy
	}
	proxy, err := s.Start(path)
	if err != nil {
		l.Close()
		os.RemoveAll(dir)
		return nil, err
	}
	if err = core.Ready(proxy.Dispatch); err != nil {
		proxy.Close()
		l.Close()
		os.RemoveAll(dir)
		return nil, errors.New("gateway core unavailable")
	}
	h := &intake{core: core, account: s.Account, secret: s.secret}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 180 * time.Second,
		MaxHeaderBytes: 16384, ErrorLog: log.New(io.Discard, "", 0)}
	g := &Gateway{Caddy: proxy, core: core, server: srv, dir: dir, stopped: make(chan struct{})}
	go func() { _ = srv.Serve(l); close(g.stopped) }()
	return g, nil
}

func (g *Gateway) Alive() bool {
	select {
	case <-g.stopped:
		return false
	default:
		return g.Caddy.Alive()
	}
}

func (g *Gateway) Close() error {
	g.once.Do(func() { _ = g.Caddy.Close(); _ = g.server.Close(); <-g.stopped; _ = os.RemoveAll(g.dir) })
	return nil
}
func (g *Gateway) Outstanding() ([]int, error) { return g.core.Outstanding() }
func (g *Gateway) Reconcile(seq int) (map[string]any, error) {
	if seq < 0 {
		return nil, errors.New("invalid gateway intent")
	}
	return g.core.Reconcile(seq)
}

type intake struct {
	core            Inbound
	account, secret string
}

func one(h http.Header, k string) string {
	if values := h.Values(k); len(values) == 1 {
		return values[0]
	}
	return ""
}

func (h *intake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	denied := func() {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":"no current unused approval"}`)
	}
	unknown := func() {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(w, `{"status":"unknown","retry":false}`)
	}
	token, ok := strings.CutPrefix(one(r.Header, "Authorization"), "Bearer ")
	text := one(r.Header, "X-Office-Approval")
	seq, err := strconv.Atoi(text)
	if r.Host != gateHost || r.ProtoMajor != 1 || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 ||
		r.Header.Values("Upgrade") != nil || r.Header.Values("Content-Encoding") != nil ||
		!ok || !hexKey.MatchString(token) || err != nil || seq < 0 || strconv.Itoa(seq) != text {
		denied()
		return
	}
	var body []byte
	switch {
	case r.Method == "GET" && r.RequestURI == "/catalog" && r.ContentLength == 0:
		// No input or output shape supplied by the Manager.
	case r.Method == "POST" && r.RequestURI == "/draft" && one(r.Header, "Content-Type") == "application/json" &&
		r.ContentLength > 0 && r.ContentLength <= BodyLimit:
		body, err = io.ReadAll(io.LimitReader(r.Body, BodyLimit+1))
		if err != nil || int64(len(body)) != r.ContentLength || !ValidDraft(body, h.account) {
			denied()
			return
		}
	default:
		denied()
		return
	}
	status, reply, err := h.core.Request(seq, token, body)
	if err != nil {
		unknown()
		return
	}
	if status >= 400 && status < 500 {
		denied()
		return
	}
	if status != 200 && status != 502 {
		unknown()
		return
	}
	data, err := jcs.Marshal(reply)
	if err != nil || reply == nil || len(data) > 131072 || bytes.Contains(data, []byte(token)) || bytes.Contains(data, []byte(h.secret)) {
		unknown()
		return
	}
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

// ValidDraft checks only the public request format. The Rust core remains
// responsible for matching the exact bytes to a current signed approval.
func ValidDraft(body []byte, account string) bool {
	if !label.MatchString(account) || len(body) == 0 || len(body) > BodyLimit {
		return false
	}
	parsed, err := jcs.Decode(body)
	obj, ok := parsed.(map[string]any)
	if err != nil || !ok || len(obj) != 4 || obj["shop"] != account || obj["publish"] != false {
		return false
	}
	artwork, _ := obj["artwork"].(string)
	variants, _ := obj["variants"].([]any)
	if !label.MatchString(artwork) || len(variants) == 0 || len(variants) > 32 {
		return false
	}
	for _, item := range variants {
		v, _ := item.(string)
		if !label.MatchString(v) {
			return false
		}
	}
	canonical, err := jcs.Encode(obj)
	return err == nil && bytes.Equal(body, canonical)
}
