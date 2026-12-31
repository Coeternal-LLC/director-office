package workspace

import (
	"encoding/base64"
	"regexp"
	"strings"

	"github.com/Coeternal-LLC/director-office/go/internal/action"
)

// A managed static site has no runtime credentials, writes or executable JS.
// Body and review are fixed private job inputs. Agents cannot alter a release
// between prepare and reserve by supplying a different path or rebuilding it.
type release struct {
	Control   string            `json:"control"`
	Host      string            `json:"host,omitempty"`
	Revision  int64             `json:"revision"`
	Files     map[string]string `json:"files,omitempty"`
	Blocked   []string          `json:"blocked,omitempty"`
	Redirects map[string]string `json:"redirects,omitempty"`
	Exposure  string            `json:"exposure_sha256,omitempty"`
}

var webPath = regexp.MustCompile(`^/[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*\.(html|txt|css|png|jpg|webp|woff2)$`)

func publicPath(v string) bool { return len(v) <= 160 && webPath.MatchString(v) }
func (x release) bundle() bool {
	if len(x.Files) > 96 || x.Files["/index.html"] == "" || len(x.Blocked) > 64 || len(x.Redirects) > 64 {
		return false
	}
	total := 0
	for path, encoded := range x.Files {
		if !publicPath(path) || len(encoded) > 81920 || encoded == "" {
			return false
		}
		b, e := base64.StdEncoding.Strict().DecodeString(encoded)
		if e != nil || base64.StdEncoding.EncodeToString(b) != encoded {
			return false
		}
		total += len(encoded)
	}
	for _, p := range x.Blocked {
		if !publicPath(p) {
			return false
		}
	}
	for p, to := range x.Redirects {
		if !publicPath(p) || x.Files[to] == "" || x.Redirects[to] != "" {
			return false
		}
	}
	return total <= 1<<20
}
func projectPlan(j job, p action.Plan) (action.Plan, execute, error) {
	if j.Maximum != 0 {
		return p, nil, invalid
	}
	switch j.Operation {
	case "publish", "remove":
		p.Capability = "4.2"
	case "pause", "restore", "freeze", "thaw", "status":
		p.Capability = "4.6"
	default:
		return resourcePlan(j, p)
	}
	var x release
	global := j.Operation == "freeze" || j.Operation == "thaw" || j.Operation == "status"
	if parse(j.Args, &x) != nil || x.Revision < 0 || x.Revision >= 1<<53-1 || !host(x.Control) || x.Host == x.Control || global != (x.Host == "") || !global && (!host(x.Host) || strings.Count(x.Host, ".") < 2) {
		return p, nil, invalid
	}
	if j.Operation == "publish" {
		if !x.bundle() || !digest.MatchString(x.Exposure) {
			return p, nil, invalid
		}
	} else if x.Files != nil || x.Blocked != nil || x.Redirects != nil || x.Exposure != "" {
		return p, nil, invalid
	}
	if j.Operation != "status" {
		// A revision is consumed even when its result is uncertain. A separately
		// authorized Director freeze must remain possible at that same revision.
		p.Key = fingerprint([]any{"sites", j.Account, x.Control, x.Revision, j.Operation, x.Host})
	}
	return p, func(s *session) (any, error) {
		origin := "https://" + x.Control
		if j.Operation == "status" {
			r, err := s.json("GET", origin+"/status", s.secret, nil)
			n, ok := r["revision"].(float64)
			if err != nil || !ok || n < 0 || n >= 1<<53 || n != float64(int64(n)) || n > 0 && !digest.MatchString(str(r["id"])) {
				return nil, uncertain
			}
			return object{"revision": n, "last_id": str(r["id"])}, nil
		}
		r, e := s.json("POST", origin+"/revision", s.secret, object{"id": s.id, "operation": j.Operation, "args": x, "expires": j.Expires})
		rev, ok := r["revision"].(float64)
		hold := j.Operation == "freeze" || j.Operation == "pause"
		if e != nil || !ok || rev >= 1<<53 || rev < 1 || float64(int64(rev)) != rev || r["id"] != s.id || r["operation"] != j.Operation ||
			!hold && rev != float64(x.Revision+1) || hold && (rev < float64(x.Revision) || rev == float64(x.Revision) && r["already_held"] != true) {
			return nil, uncertain
		}
		return object{"id": s.id, "site_sha256": hash(x.Host), "release_sha256": fingerprint(x), "revision": int64(rev)}, nil
	}, nil
}
