package inspectcmd

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/observe"
)

// Independent consumer of the mirror's public observation chain. The trust
// anchors and last accepted head live outside the observed checkout.
type watchPolicy struct {
	Observer   string `json:"observer"`
	URL        string `json:"health_url"`
	Repository string `json:"repository"`
	Workflow   string `json:"workflow"`
	Ref        string `json:"ref"`
	Keys       string `json:"jwks_sha256"`
	Count      int    `json:"minimum_count"`
	Head       string `json:"minimum_head"`
	MaxAge     int    `json:"max_age_seconds"`
	MaxGap     int    `json:"max_gap_seconds"`
}
type transition struct {
	Number int       `json:"number"`
	At     time.Time `json:"at"`
	Kind   string    `json:"kind"`
	Status string    `json:"status"`
}
type watchState struct {
	Policy   string       `json:"policy"`
	Checked  time.Time    `json:"checked"`
	Count    int          `json:"count"`
	Head     string       `json:"head"`
	At       time.Time    `json:"observed"`
	Entries  int          `json:"office_entries"`
	Feed     string       `json:"feed"`
	Probe    string       `json:"last_probe"`
	Sequence int          `json:"sequence"`
	Events   []transition `json:"history"`
}

func (s *watchState) event(at time.Time, kind, status string) {
	s.Sequence++
	s.Events = append(s.Events, transition{s.Sequence, at, kind, status})
	if len(s.Events) > 256 {
		s.Events = s.Events[1:]
	}
}
func (s watchState) valid(pin string, now time.Time) bool {
	if s.Policy != pin || s.Checked.IsZero() || s.Checked.After(now) || s.At.After(s.Checked) || s.Count < 0 || s.Entries < 0 ||
		s.Sequence < 1 || len(s.Events) != min(s.Sequence, 256) {
		return false
	}
	for i, x := range s.Events {
		if x.Number != s.Sequence-len(s.Events)+i+1 || x.At.IsZero() || x.At.After(s.Checked) {
			return false
		}
	}
	if s.Count == 0 {
		return s.Head == "" && s.At.IsZero() && s.Probe == ""
	}
	return e.Digest(s.Head) && !s.At.IsZero() && s.Probe != ""
}
func watchFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return nil, invalid
	}
	return os.ReadFile(path)
}

func watch(repo, dir, pin string, now time.Time) (any, error) {
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 || !e.Digest(pin) {
		return nil, invalid
	}
	f, err := os.Open(dir)
	if err != nil {
		return nil, invalid
	}
	defer f.Close()
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return nil, invalid
	}
	var p watchPolicy
	b, err := watchFile(filepath.Join(dir, "watch-policy.json"))
	if err != nil || e.SHA(b) != pin || jcs.Exact(b, &p) != nil || !e.ID(p.Observer) || p.Repository == "" || p.Ref == "" || p.Workflow == "" ||
		!e.Digest(p.Keys) || p.Count < 1 || !e.Digest(p.Head) || p.MaxAge < 1 || p.MaxAge > 604800 || p.MaxGap < 1 || p.MaxGap > 604800 {
		return nil, invalid
	}
	u, err := url.Parse(p.URL)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Hostname() == "" || p.URL != "https://"+u.Host+"/health" {
		return nil, invalid
	}
	b, err = watchFile(filepath.Join(dir, "jwks.json"))
	if err != nil || e.SHA(b) != p.Keys {
		return nil, invalid
	}
	if _, err := jcs.Decode(b); err != nil {
		return nil, invalid
	}
	keys, err := observe.ParseJWKS(b)
	if err != nil || len(keys) == 0 {
		return nil, invalid
	}
	path := filepath.Join(dir, "watch-state.json")
	var state watchState
	if _, err = os.Lstat(path); err == nil {
		b, err = watchFile(path)
		if err != nil || jcs.Exact(b, &state) != nil || !state.valid(pin, now) {
			return nil, invalid
		}
	} else if !os.IsNotExist(err) {
		return nil, invalid
	}
	before := state.Sequence
	next, status := p.scan(repo, keys, state, now)
	if next.Feed != status {
		next.event(now, "feed", status)
		next.Feed = status
	}
	next.Policy, next.Checked = pin, now
	body, err := json.Marshal(next)
	if err != nil || !next.valid(pin, now) || publish(path, body) != nil {
		return nil, invalid
	}
	return map[string]any{"state": next, "new_events": next.Sequence - before,
		"incident": status != "current" || next.Probe != "reachable"}, nil
}

// Trust token times at observation, never as bearer credentials at replay.
// A stale feed cannot imply that a previously unreachable Office recovered.
func (p watchPolicy) scan(repo string, keys observe.JWKS, prior watchState, now time.Time) (watchState, string) {
	dir := observe.Dir(repo, p.Observer)
	files, err := os.ReadDir(dir)
	if err != nil {
		return prior, "unavailable"
	}
	rule := observe.Rule{Repository: p.Repository, Workflow: p.Workflow, Ref: p.Ref}
	s := watchState{Sequence: prior.Sequence, Events: append([]transition(nil), prior.Events...), Feed: prior.Feed}
	var prev any
	remaining := int64(128 << 20)
	for _, file := range files {
		if !strings.HasSuffix(file.Name(), ".jsonl") {
			continue
		}
		info, err := file.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > remaining {
			return prior, "invalid"
		}
		remaining -= info.Size()
		lines, err := observe.Read(filepath.Join(dir, file.Name()))
		if err != nil {
			return prior, "invalid"
		}
		for _, line := range lines {
			o := line.Observation
			before, present := o["prev_sha256"]
			if !present || before != prev || o["observer"] != p.Observer || o["schema"] != observe.Schema {
				return prior, "invalid"
			}
			claims, err := observe.VerifyToken(line.Token, o, keys, rule)
			if err != nil {
				return prior, "invalid"
			}
			at, err := time.Parse(time.RFC3339Nano, entry.Str(o["time"]))
			iat, iok := entry.Int(claims["iat"])
			exp, eok := entry.Int(claims["exp"])
			nbf, nok := entry.Int(claims["nbf"])
			if err != nil || !at.After(s.At) || at.After(now) || !iok || !eok || !nok || nbf > iat || exp <= iat || exp-iat > 900 ||
				int64(iat) > now.Unix() || at.Unix() < int64(nbf) || at.Unix() >= int64(exp) {
				return prior, "invalid"
			}
			office, _ := o["office"].(map[string]any)
			reachable, ok := office["reachable"].(bool)
			if !ok || office["url"] != p.URL {
				return prior, "invalid"
			}
			probe := "unreachable"
			if reachable {
				n, ok := entry.Int(office["entries"])
				if !ok || office["ok"] != true || office["http_status"] != float64(200) {
					return prior, "invalid"
				}
				if n < s.Entries {
					return prior, "counter_regressed"
				}
				s.Entries = n
				probe = "reachable"
			} else if office["ok"] == true && office["http_status"] == float64(200) {
				return prior, "invalid"
			}
			if m, ok := o["mirror"]; ok {
				result, _ := m.(map[string]any)
				code, valid := entry.Int(result["exit"])
				if !valid || code > 3 {
					return prior, "invalid"
				}
				if code != 0 && reachable {
					probe = "mirror_failed"
				}
			}
			s.Count++
			s.Head, err = observe.Hash(o)
			if err != nil {
				return prior, "invalid"
			}
			if s.Count == p.Count && s.Head != p.Head || s.Count == prior.Count && (s.Head != prior.Head || !at.Equal(prior.At) || s.Entries != prior.Entries || probe != prior.Probe) {
				return prior, "fork"
			}
			if s.Count > prior.Count && s.Count >= p.Count {
				if !s.At.IsZero() && at.Sub(s.At) > time.Duration(p.MaxGap)*time.Second {
					s.event(at, "delivery", "gap")
				}
				if probe != s.Probe || s.Count == p.Count {
					s.event(at, "probe", probe)
				}
			}
			prev, s.At, s.Probe = s.Head, at, probe
		}
	}
	if s.Count == 0 {
		return prior, "unavailable"
	}
	if s.Count < p.Count || s.Count < prior.Count {
		return prior, "truncated"
	}
	if now.Sub(s.At) > time.Duration(p.MaxAge)*time.Second {
		return s, "stale"
	}
	return s, "current"
}
