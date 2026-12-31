package server

// HTTP routes. Setup and startup are in main.go; the route list is in routes() below.

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"github.com/Coeternal-LLC/director-office/go/internal/approval"
	"github.com/Coeternal-LLC/director-office/go/internal/designs"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/office"
)

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func (s *server) health(w http.ResponseWriter, _ *http.Request) {
	_, count, err := s.office.Store.Page(-1, 0)
	if err != nil {
		unavailable(w)
		return
	}
	status, body := http.StatusOK, map[string]any{"ok": s.startupErr == "", "version": s.cfg.ServiceVersion,
		"model": s.model.Describe(), "entries": count, "signed": len(s.keys) > 0}
	if s.ops != nil {
		body["ordinary_service"] = s.ops.permit("")
	}
	if s.gate != nil {
		body["gateway"] = s.gate.Alive()
	}
	if (s.authority != nil && !s.authority.Alive()) || (s.gate != nil && !s.gate.Alive()) {
		status, body["ok"] = 503, false
	}
	if s.startupErr != "" {
		status, body["error"] = http.StatusServiceUnavailable, s.startupErr
	}
	writeJSON(w, status, body)
}

func (s *server) identity(w http.ResponseWriter, _ *http.Request) {
	var anchor any
	if s.office.Anchorer != nil {
		anchor = s.office.Anchorer.Status()
	}
	writeJSON(w, http.StatusOK, map[string]any{"app": s.app, "entry_signing_keys": s.keys,
		"callers": callerNames(s.cfg.Callers), "anchor": anchor, "anchor_error": nilIfEmpty(s.anchorErr),
		"manager": s.managerInfo(), "shop": s.shopInfo(), "auditor": s.auditorInfo(), "private_files": s.privateInfo(), "collect": s.sourceNames(),
		"attest_error": nilIfEmpty(s.attestErr), "github": s.githubInfo(), "startup_error": nilIfEmpty(s.startupErr)})
}

func (s *server) entries(w http.ResponseWriter, r *http.Request) {
	select {
	case s.pages <- struct{}{}:
		defer func() { <-s.pages }()
	default:
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	from, limit := 0, 1000
	if v := r.URL.Query().Get("from"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			http.Error(w, "from must be a whole number", http.StatusBadRequest)
			return
		}
		from = n
	}
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 10000 {
			http.Error(w, "limit must be 1 to 10000", http.StatusBadRequest)
			return
		}
		limit = n
	}
	lines, count, err := s.office.Store.Page(from, limit)
	if err != nil {
		unavailable(w)
		return
	}
	// Slow readers can retain a slot while making progress, up to 90s.
	// Reset once per 128 KiB, including within a single large record.
	control := http.NewResponseController(w)
	end := time.Now().Add(90 * time.Second)
	budget := 0
	w.Header().Set("Content-Type", "application/jsonl")
	w.Header().Set("X-Entry-Count", strconv.Itoa(count))
	for _, line := range lines {
		for len(line) > 0 {
			if budget == 0 {
				deadline := time.Now().Add(10 * time.Second)
				if deadline.After(end) {
					deadline = end
				}
				_ = control.SetWriteDeadline(deadline)
				budget = 128 << 10
			}
			n := min(budget, len(line))
			if _, err := w.Write(line[:n]); err != nil {
				return
			}
			line, budget = line[n:], budget-n
		}
		if _, err := io.WriteString(w, "\n"); err != nil {
			return
		}
	}
}

func (s *server) latest(w http.ResponseWriter, _ *http.Request) {
	last, err := s.office.Store.CheckedLast()
	if err != nil {
		unavailable(w)
		return
	}
	if last == nil {
		http.Error(w, `{"detail":"no entries yet"}`, http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	b, err := jcs.Encode(last)
	if err != nil {
		unavailable(w)
		return
	}
	w.Write(b)
}

func (s *server) decide(w http.ResponseWriter, r *http.Request) {
	if len(s.cfg.Callers) == 0 {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"detail": "no callers configured"})
		return
	}
	caller, ok := s.authenticate(r.Header.Get("Authorization"))
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"detail": "bad token"})
		return
	}
	if s.startupErr != "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"detail": s.startupErr})
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, 1<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": err.Error()})
		return
	}
	v, err := jcs.Decode(raw)
	body, _ := v.(map[string]any)
	q, qok := body["question"].(string)
	ctx, cok := body["context"].(map[string]any)
	if _, present := body["context"]; !present {
		ctx, cok = map[string]any{}, true
	}
	if err != nil || !qok || !cok {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"detail": `body must be {"question": string, "context": object}`})
		return
	}
	for _, name := range []string{"review_of", "github_grant", "github_grant_revoke"} {
		if _, reserved := ctx[name]; reserved {
			writeJSON(w, 422, map[string]string{"detail": "use the dedicated Office procedure"})
			return
		}
	}
	if proposal, ok := ctx["proposal"].(map[string]any); ok && (proposal["kind"] == "gateway_grant" || proposal["kind"] == "gateway_revoke") {
		if s.gate == nil || s.authority.Call("gateway_check", proposal, nil) != nil {
			writeJSON(w, 422, map[string]any{"detail": "invalid gateway proposal"})
			return
		}
	}
	intent, result, err := s.office.Decide(caller, map[string]any{"question": q, "context": ctx})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"detail": "operation unconfirmed, check the record before retrying"})
		return
	}
	mc, _ := result["model_call"].(map[string]any)
	writeJSON(w, http.StatusOK, map[string]any{"intent_seq": intent["seq"], "result_seq": result["seq"],
		"outcome": result["outcome"], "entry_sha256": result["entry_sha256"], "output": result["output"],
		"receipt_id": mc["receipt_id"]})
}

// anchorNow anchors immediately (ignoring the interval, not the "nothing new" check), for a caller.
func (s *server) anchorNow(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authenticate(r.Header.Get("Authorization")); !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"detail": "bad token"})
		return
	}
	intent, result, why, err := s.office.Anchor(true)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"detail": "operation unconfirmed, check the record before retrying"})
		return
	}
	if why != "" {
		writeJSON(w, http.StatusOK, map[string]any{"skipped": why})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"intent_seq": intent["seq"], "result_seq": result["seq"],
		"outcome": result["outcome"], "output": result["output"]})
}

func (s *server) managerInfo() any {
	if s.office.Manager == nil {
		return map[string]any{"enabled": false, "why": s.managerErr, "toolsets_off": s.toolsetsOff}
	}
	m, err := s.office.CurrentManager()
	if err != nil {
		out := s.office.Manager.Describe()
		out["enabled"], out["toolsets_off"], out["why_no_model"] = true, s.toolsetsOff, "manager configuration or history unavailable"
		return out
	}
	out := m.Describe()
	out["enabled"], out["toolsets_off"] = true, s.toolsetsOff
	if id, err := m.ID(); err == nil {
		st := s.office.Standing(id)
		out["id"], out["standing"] = id, map[string]any{"replaced": st.Replaced, "last_review_seq": st.ReviewSeq, "suspended_by_seq": st.SuspendedBySeq,
			"last_decision": st.Decision}
	}
	return out
}

func (s *server) auditorInfo() any {
	m := map[string]any{"model": nil, "why": s.auditorOff, "base_url": s.cfg.AuditorBaseURL}
	if p, ok, err := approval.InForce(s.office.Store.All()); ok && err == nil {
		m["model"], m["set_at_seq"] = p.Audit["model"], p.Seq
	}
	return m
}

// audit: POST /audit by a named caller; the office reconciles the period since the last audit and
// the auditor model, if configured, writes findings.
func (s *server) audit(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(r.Header.Get("Authorization"))
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"detail": "bad token"})
		return
	}
	if s.startupErr != "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"detail": s.startupErr})
		return
	}
	var body struct {
		FromSeq *int     `json:"from_seq"`
		ToSeq   *int     `json:"to_seq"`
		Checks  []string `json:"checks"`
		Focus   string   `json:"focus"`
	}
	if r.ContentLength != 0 {
		dec := json.NewDecoder(io.LimitReader(r.Body, 1<<16))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&body); err != nil && err != io.EOF {
			writeJSON(w, http.StatusBadRequest, map[string]any{"detail": "invalid audit request"})
			return
		}
	}
	req := office.AuditRequest{FromSeq: body.FromSeq, ToSeq: body.ToSeq, Checks: body.Checks, Focus: body.Focus}
	intent, result, err := s.office.Audit(caller, req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"detail": err.Error(), "checks": office.CheckNames()})
		return
	}
	in, _ := intent["input"].(map[string]any)
	writeJSON(w, http.StatusOK, map[string]any{"intent_seq": intent["seq"], "result_seq": result["seq"],
		"outcome": result["outcome"], "failed_checks": in["failed"], "checks": in["checks"], "output": result["output"]})
}

// managerTask: POST /manager/task {"task": "...", "context": {...}} by a named caller.
func (s *server) managerTask(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(r.Header.Get("Authorization"))
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"detail": "bad token"})
		return
	}
	if s.startupErr != "" || s.office.Manager == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"detail": "manager is not available: " + s.managerErr + s.startupErr})
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, 1<<20))
	v, derr := jcs.Decode(raw)
	body, _ := v.(map[string]any)
	task, tok := body["task"].(string)
	ctx, cok := body["context"].(map[string]any)
	if _, present := body["context"]; !present {
		ctx, cok = map[string]any{}, true
	}
	if err != nil || derr != nil || !tok || strings.TrimSpace(task) == "" || !cok {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"detail": `body must be {"task": string, "context": object}`})
		return
	}
	intent, result, err := s.office.ManagerTask(caller, task, ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"detail": "operation unconfirmed, check the record before retrying"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"intent_seq": intent["seq"], "result_seq": result["seq"],
		"outcome": result["outcome"], "output": result["output"]})
}

// review: POST /review by a named caller; the Director retains or replaces the manager.
func (s *server) review(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(r.Header.Get("Authorization"))
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"detail": "bad token"})
		return
	}
	if s.startupErr != "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"detail": s.startupErr})
		return
	}
	intent, result, why, err := s.office.Review(caller)
	next, remaining, problem := s.office.ReviewBacklog()
	out := map[string]any{"next": next, "remaining": remaining, "backlog_unknown": problem != nil && next < 0}
	if problem != nil {
		// ReviewBacklog returns only fixed messages and a log sequence.
		out["backlog_problem"] = problem.Error()
	}
	status := http.StatusOK
	switch {
	case err != nil:
		status = http.StatusInternalServerError
		out["detail"] = "operation unconfirmed, check the record before retrying"
	case why != "":
		out["skipped"] = why
	default:
		out["intent_seq"], out["result_seq"] = intent["seq"], result["seq"]
		out["outcome"], out["decision"], out["output"] = result["outcome"], office.Decision(result), result["output"]
	}
	writeJSON(w, status, out)
}

// authenticate returns the caller whose token hash matches. Every configured hash is compared, in
// constant time, so timing reveals neither which callers exist nor how close a guess was.
func (s *server) authenticate(header string) (string, bool) {
	supplied, found := strings.CutPrefix(header, "Bearer ")
	if !found || strings.TrimSpace(supplied) == "" {
		return "", false
	}
	h := sha256.Sum256([]byte(strings.TrimSpace(supplied)))
	match := ""
	for name, want := range s.cfg.Callers {
		if subtle.ConstantTimeCompare(h[:], want[:]) == 1 {
			match = name
		}
	}
	return match, match != ""
}

func callerNames(m map[string][32]byte) []string {
	out := make([]string, 0, len(m))
	for name := range m {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func unavailable(w http.ResponseWriter) {
	writeJSON(w, 503, map[string]any{"ok": false, "detail": "Office journal unavailable"})
}
func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	if s.ops != nil {
		mux.HandleFunc("POST /operations", s.operation)
	}
	mux.HandleFunc("GET /gateway/scopes", s.gatewayRoute)
	mux.HandleFunc("GET /gateway/outstanding", s.gatewayRoute)
	mux.HandleFunc("POST /gateway/reconcile", s.gatewayRoute)
	mux.HandleFunc("GET /health", s.health)
	mux.HandleFunc("GET /identity", s.identity)
	mux.HandleFunc("GET /entries", s.entries)
	mux.HandleFunc("GET /entries/latest", s.latest)
	mux.HandleFunc("GET /private", s.privateList)
	mux.HandleFunc("GET /private/{seq}", s.privateFile)
	mux.HandleFunc("POST /decide", s.decide)
	mux.HandleFunc("POST /anchor", s.anchorNow)
	mux.HandleFunc("POST /collect", s.collectNow)
	mux.HandleFunc("POST /manager/task", s.managerTask)
	mux.HandleFunc("POST /review", s.review)
	mux.HandleFunc("POST /audit", s.audit)
	if s.ops == nil {
		mux.HandleFunc("GET /github/app", func(w http.ResponseWriter, _ *http.Request) { s.githubAppStatus(w, nil) })
		mux.HandleFunc("GET /github/app/setup", s.githubAppSetup)
		mux.HandleFunc("GET /github/app/callback", s.githubAppCallback)
		mux.HandleFunc("GET /github/grants", s.githubGrants)
		mux.HandleFunc("POST /github/grants", s.proposeGrant)
		mux.HandleFunc("POST /github/grants/revoke", s.revokeGrant)
		mux.HandleFunc("POST /github/token", s.issueToken)
	}
	mux.HandleFunc("GET /shop/products", s.shopProducts)
	mux.HandleFunc("POST /shop/orders", s.shopPlaceOrder)
	mux.HandleFunc("GET /shop/orders/{id}", s.shopOrder)
	mux.HandleFunc("GET /designs/{file}", serveDesign)
	s.cardRoutes(mux)
	s.chatRoutes(mux)
	var routes http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.ops != nil && !s.ops.permit("") {
			switch r.URL.Path {
			case "/health", "/identity", "/entries", "/entries/latest", "/operations", "/private", "/gateway/outstanding", "/gateway/reconcile":
			default:
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
	if s.commerce != nil {
		routes = s.commerce.handler(s.authority, routes)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.authority != nil && !s.authority.Alive() {
			unavailable(w)
			return
		}
		if len(r.Header.Values("Authorization")) > 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		routes.ServeHTTP(w, r)
	})
}

// privateInfo says whether entries' private files are being written, and to whom.
func (s *server) privateInfo() map[string]any {
	if s.office.Private == nil {
		return map[string]any{"on": false, "why": nilIfEmpty(s.privateErr)}
	}
	return map[string]any{"on": true, "recipients": s.office.Private.Names}
}

// privateList lists the seqs that have a private file. The files are encrypted to the record's
// readers, so they are served to anyone; the mirror copies them beside the entries.
func (s *server) privateList(w http.ResponseWriter, _ *http.Request) {
	seqs := []int{}
	if s.office.Private != nil {
		files, _ := filepath.Glob(filepath.Join(s.office.Private.Dir, "*.age"))
		for _, f := range files {
			if n, err := strconv.Atoi(strings.TrimSuffix(filepath.Base(f), ".age")); err == nil {
				seqs = append(seqs, n)
			}
		}
	}
	sort.Ints(seqs)
	writeJSON(w, http.StatusOK, map[string]any{"seqs": seqs})
}

func (s *server) privateFile(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(r.PathValue("seq"))
	if err != nil || n < 0 || s.office.Private == nil {
		http.Error(w, "no such private file", http.StatusNotFound)
		return
	}
	b, err := os.ReadFile(s.office.Private.Path(n))
	if err != nil {
		http.Error(w, "no such private file", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write(b)
}

// collectNow runs every vendor source (or ?source=<name>) once and records each as an entry.
func (s *server) collectNow(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authenticate(r.Header.Get("Authorization")); !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"detail": "bad token"})
		return
	}
	if s.startupErr != "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"detail": s.startupErr})
		return
	}
	want := r.URL.Query().Get("source")
	out := []any{}
	for _, src := range s.sources {
		if want != "" && src.Name() != want {
			continue
		}
		e, err := s.office.Collect(src)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"detail": "operation unconfirmed, check the record before retrying", "done": out})
			return
		}
		ev, _ := e["evidence"].(map[string]any)
		out = append(out, map[string]any{"source": src.Name(), "seq": e["seq"], "outcome": e["outcome"],
			"summary": ev["summary"], "error": ev["error"]})
	}
	writeJSON(w, http.StatusOK, map[string]any{"collected": out})
}

func (s *server) sourceNames() []string {
	names := []string{}
	for _, src := range s.sources {
		names = append(names, src.Name())
	}
	return names
}

// serveDesign serves the company's built-in designs (go/internal/designs), for printers that fetch
// print files by URL. The ETag is the file's SHA-256, the digest the log names.
func serveDesign(w http.ResponseWriter, r *http.Request) {
	name, ok := strings.CutSuffix(r.PathValue("file"), ".png")
	if !ok {
		http.NotFound(w, r)
		return
	}
	b, err := designs.PNG(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	sum, _ := designs.SHA256(name)
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("ETag", `"`+sum+`"`)
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Write(b)
}
