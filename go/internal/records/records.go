// Package records handles correspondence, outside copies and reviewed public
// work. A job selects a compiled route, never a URL or a credential.
package records

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/action"
	"github.com/Coeternal-LLC/director-office/go/internal/core"
	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

type object = map[string]any
type records struct {
	get    func(string) string
	client *http.Client
}

func New(env func(string) string, _ *core.Client) (action.Handler, error) {
	office, err := e.Load(func(k string) string { return env(strings.Replace(k, "OBLIGATIONS", "RECORDS", 1)) }, action.Check)
	if office == nil || err != nil {
		return nil, err
	}
	r := records{env, &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 2, IdleConnTimeout: time.Minute}, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	return func(ctx context.Context, raw json.RawMessage, run action.Run) (any, error) {
		var q e.Request
		if !office.Available() || e.Decode(raw, &q) != nil || !e.ID(q.ID) {
			return nil, e.Denied
		}
		job := e.Job{Office: office, Request: q, Context: ctx, Run: run}
		switch q.Op {
		case "release_open", "release_merge":
			return r.release(job)
		case "archive", "recover":
			return r.archive(job)
		case "issue", "issues", "document", "write_document", "new_issue", "edit_issue", "thread", "item", "status", "post", "answer", "report":
			return r.work(job)
		case "inbox", "receive", "delivery", "reply", "notice":
			return r.mail(job)
		}
		return nil, e.Denied
	}, nil
}

func (r records) fetch(req *http.Request, limit int64) ([]byte, error) {
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, e.Uncertain
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, e.Uncertain
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, e.Uncertain
	}
	return b, nil
}

func (r records) api(ctx context.Context, verb, path, credential, id string, body, out any) error {
	secret := r.get(credential)
	if secret == "" || strings.ContainsAny(secret, " \r\n\t") {
		return e.Denied
	}
	var b []byte
	if body != nil {
		var err error
		if b, err = jcs.Marshal(body); err != nil {
			return e.Denied
		}
	}
	req, err := http.NewRequestWithContext(ctx, verb, path, bytes.NewReader(b))
	if err != nil {
		return e.Denied
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	if body != nil {
		req.GetBody = nil
		req.Close = true
		req.Header.Set("Content-Type", "application/json")
	}
	if id != "" {
		req.Header.Set("Idempotency-Key", id)
	}
	data, err := r.fetch(req, 4<<20)
	if err != nil {
		return err
	}
	if _, err = jcs.Decode(data); err != nil || json.Unmarshal(data, out) != nil {
		return e.Uncertain
	}
	return nil
}
