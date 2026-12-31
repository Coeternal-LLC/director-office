package server

import (
	"errors"
	"github.com/Coeternal-LLC/director-office/go/internal/core"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/gateway"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	_ "github.com/Coeternal-LLC/director-office/go/internal/toolsets/gateway"
	"io"
	"net/http"
	"sync"
)

type access struct {
	client *core.Client
	config *gateway.Settings
	lookup sync.Mutex
}

func (a *access) Ready(dispatch string) error {
	return a.client.Call("gateway_ready", map[string]any{"origin": a.config.Origin, "account": a.config.Account, "dispatch": dispatch}, nil)
}
func (a *access) Request(seq int, bearer string, body []byte) (int, map[string]any, error) {
	var out struct {
		Status int
		Reply  map[string]any
	}
	err := a.client.Call("gateway_request", map[string]any{"seq": seq, "bearer": bearer, "body": body}, &out)
	if errors.Is(err, core.ErrDenied) {
		return 403, map[string]any{"error": "no current unused approval"}, nil
	}
	// An accepted write may have lost its reply. Ask once for a receipt.
	// Never send the draft again, including on restart.
	if err == nil && body != nil && out.Status == 502 && out.Reply["status"] == "unknown" {
		if intent, ok := entry.Int(out.Reply["intent_seq"]); ok && intent >= 0 {
			go func() { _, _ = a.Reconcile(intent) }()
		}
	}
	return out.Status, out.Reply, err
}
func (a *access) Outstanding() ([]int, error) {
	var seq []int
	err := a.client.Call("gateway_outstanding", nil, &seq)
	return seq, err
}
func (a *access) Reconcile(seq int) (map[string]any, error) {
	a.lookup.Lock()
	defer a.lookup.Unlock()
	var result map[string]any
	err := a.client.Call("gateway_reconcile", map[string]any{"seq": seq}, &result)
	return result, err
}
func (s *server) close() {
	if s.gate != nil {
		_ = s.gate.Close()
	}
	if s.authority != nil {
		s.authority.Close()
	}
}
func (s *server) gatewayRoute(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if _, ok := s.authenticate(r.Header.Get("Authorization")); !ok || len(r.Header.Values("Authorization")) != 1 {
		writeJSON(w, 401, map[string]any{"detail": "bad token"})
		return
	}
	if s.gate == nil {
		writeJSON(w, 404, map[string]any{"detail": "gateway off"})
		return
	}
	switch r.URL.Path {
	case "/gateway/scopes":
		writeJSON(w, 200, s.office.Service["gateway"])
		return
	case "/gateway/outstanding":
		if rows, err := s.gate.Outstanding(); err == nil {
			writeJSON(w, 200, map[string]any{"intent_seqs": rows})
			return
		}
	case "/gateway/reconcile":
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024))
		if err == nil {
			v, err := jcs.Decode(raw)
			args, _ := v.(map[string]any)
			if n, ok := entry.Int(args["intent_seq"]); err == nil && ok && len(args) == 1 && n >= 0 {
				if result, err := s.gate.Reconcile(n); err == nil {
					writeJSON(w, 200, result)
					return
				}
				writeJSON(w, 409, map[string]any{"detail": "no matching receipt"})
				return
			}
		}
		writeJSON(w, 400, map[string]any{"detail": "expected an intent sequence"})
		return
	}
	writeJSON(w, 503, map[string]any{"detail": "gateway history unavailable"})
}
