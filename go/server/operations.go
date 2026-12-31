package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/action"
	"github.com/Coeternal-LLC/director-office/go/internal/approval"
	"github.com/Coeternal-LLC/director-office/go/internal/core"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/merchant"
	"github.com/Coeternal-LLC/director-office/go/internal/records"
	"github.com/Coeternal-LLC/director-office/go/internal/treasury"
	"github.com/Coeternal-LLC/director-office/go/internal/workspace"
)

// Keep private operator access separate from general Office callers. A token
// alone never approves a write. The independent reviewer signs its exact plan.
type operations struct {
	path     string
	digest   [32]byte
	operator []byte
	adapters map[string]action.Handler
}

func (s *server) controls(c *core.Config, get func(string) string) error {
	path, pin, access := get("OFFICE_CONTROLS"), get("OFFICE_CONTROLS_SHA256"), get("OFFICE_OPERATOR_SHA256")
	if path == "" && pin == "" && access == "" {
		return nil
	}
	invalid := errors.New("check Office policy, checkpoint and dedicated operator")
	token, err := hex.DecodeString(access)
	if err != nil || len(token) != 32 || !filepath.IsAbs(path) || c.SignerSocket == "" || !filepath.IsAbs(c.Checkpoint) {
		return invalid
	}
	for _, caller := range s.cfg.Callers {
		if subtle.ConstantTimeCompare(caller[:], token) == 1 {
			return invalid
		}
	}
	raw, err := os.ReadFile(path)
	digest := sha256.Sum256(raw)
	if err != nil || len(raw) > 1<<20 || pin != hex.EncodeToString(digest[:]) {
		return invalid
	}
	if _, err = jcs.Decode(raw); err != nil {
		return invalid
	}
	c.Controls, c.ControlsPath = raw, path
	c.Service["controls_sha256"] = pin
	s.ops = &operations{path: path, digest: digest, operator: token, adapters: map[string]action.Handler{}}
	return nil
}

func (s *server) operation(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	h := sha256.Sum256([]byte(secret))
	if !ok || len(secret) < 32 || len(r.Header.Values("Authorization")) != 1 || subtle.ConstantTimeCompare(h[:], s.ops.operator) != 1 {
		w.WriteHeader(401)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
	if err != nil {
		w.WriteHeader(413)
		return
	}
	if s.office.Private == nil || r.Context().Err() != nil {
		unavailable(w)
		return
	}
	keep := action.Archive(func(v map[string]any) error {
		_, err := s.office.Private.Save("operations", v)
		return err
	})
	// Complete an admitted action even when the HTTP response is lost.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Minute)
	defer cancel()
	out, err := keep.Execute(ctx, raw, s.ops.adapters, s.authority.Call, s.ops.permit)
	if err != nil {
		writeJSON(w, 409, map[string]string{"state": "unconfirmed", "detail": "Inspect the signed record before retrying."})
		return
	}
	writeJSON(w, 200, out)
}

func (s *server) mountAdapters(get func(string) string) error {
	if s.ops == nil {
		return nil
	}
	for name, load := range map[string]func(func(string) string, *core.Client) (action.Handler, error){
		"merchant":    merchant.New,
		"records":     records.New,
		"workspace":   workspace.New,
		"obligations": treasury.New,
	} {
		h, err := load(get, s.authority)
		if err != nil {
			return err
		}
		if h != nil {
			s.ops.adapters[name] = h
		}
	}
	s.ops.adapters["appoint"] = s.appoint
	return nil
}

// Absent marker permits ordinary service. Any unexpected state stops it.
// Settlement also requires a separate grant, independent proofs and a rule.
func (o *operations) permit(capability string) bool {
	b, err := os.ReadFile(o.path)
	if err != nil || sha256.Sum256(b) != o.digest {
		return false
	}
	file := o.path + ".stop"
	info, err := os.Lstat(file)
	if os.IsNotExist(err) {
		return capability != "8.7"
	}
	if capability != "8.7" || err != nil || !info.Mode().IsRegular() {
		return false
	}
	b, err = os.ReadFile(file)
	return err == nil && string(b) == "settlement\n"
}

func (s *server) appoint(_ context.Context, input json.RawMessage, run action.Run) (any, error) {
	var q struct {
		Role  string `json:"role"`
		Model string `json:"model"`
	}
	if json.Unmarshal(input, &q) != nil {
		return nil, core.ErrDenied
	}
	model, key := approval.Seat(s.office.Store.All(), q.Role)
	if key == "" || q.Model != model {
		return nil, core.ErrDenied
	}
	cap := map[string]string{"manager": "7.1", "auditor": "7.2"}[q.Role]
	return run(action.Plan{Company: "creator", Account: "office", Capability: cap, Operation: "appoint_" + q.Role, Key: key, Payload: q}, func(id string) (any, error) {
		_, current := approval.Seat(s.office.Store.All(), q.Role)
		if current != id {
			return nil, core.ErrDenied
		}
		return map[string]string{"appointment": id}, nil
	})
}
