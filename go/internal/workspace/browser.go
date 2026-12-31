package workspace

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/Coeternal-LLC/director-office/go/internal/action"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

//go:embed chromium.mjs
var chromium string

type renderer struct{ node, chrome string }

func (r renderer) run(ctx context.Context, address string, doc []byte, options object) (object, error) {
	if !filepath.IsAbs(r.node) || !filepath.IsAbs(r.chrome) || len(doc) > 1<<20 || !utf8.Valid(doc) {
		return nil, invalid
	}
	home, e := os.MkdirTemp("", "office-render-")
	if e != nil {
		return nil, uncertain
	}
	defer os.RemoveAll(home)
	options["url"], options["document"], options["chrome"], options["profile"] = address, base64.StdEncoding.EncodeToString(doc), r.chrome, filepath.Join(home, "profile")
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.node, "--input-type=module", "-e", chromium)
	cmd.Dir = home
	cmd.Env = []string{"HOME=" + home, "TMPDIR=" + home, "PATH=/usr/bin:/bin"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.Stdin = bytes.NewReader(args(options))
	out, e := cmd.StdoutPipe()
	if e != nil || cmd.Start() != nil {
		return nil, uncertain
	}
	b, e := io.ReadAll(io.LimitReader(out, 4<<20+1))
	if e != nil || len(b) > 4<<20 {
		cancel()
	}
	if cmd.Wait() != nil || ctx.Err() != nil {
		return nil, uncertain
	}
	data, e := jcs.Decode(b)
	if e != nil || obj(data) == nil {
		return nil, uncertain
	}
	return obj(data), nil
}

type origin struct {
	Host string `json:"host"`
	IP   string `json:"ip"`
}

func (o origin) ok() bool {
	ip, e := netip.ParseAddr(o.IP)
	return host(o.Host) && e == nil && ip.Is4() && ip.IsGlobalUnicast() && !ip.IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(ip)
}
func (o origin) base() string { return "https://" + o.Host }

type siteHTTP struct {
	*session
	origin
}

var endpoint = regexp.MustCompile(`^/([a-zA-Z0-9_-]+/)*[a-zA-Z0-9_-]*(\.[a-zA-Z0-9_-]+)?$`)

func sitePath(p string) bool {
	return len(p) <= 240 && endpoint.MatchString(p) && !strings.Contains(p, "/.")
}

type response struct {
	status  int
	headers http.Header
	body    []byte
}

func (r response) object() object {
	v, e := jcs.Decode(r.body)
	if e != nil {
		return nil
	}
	return obj(v)
}
func (v siteHTTP) exchange(method, path, auth, content string, data []byte) (response, error) {
	base, token, query := strings.Cut(path, "?token=")
	if !v.ok() || !sitePath(base) || query && (method != "GET" || v.Operation != "login-link" || !loginToken.MatchString(token)) {
		return response{}, invalid
	}
	client := *v.client
	if t, ok := client.Transport.(*http.Transport); ok {
		tr := t.Clone()
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != v.Host+":443" {
				return nil, invalid
			}
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp4", v.IP+":443")
		}
		client.Transport = tr
	}
	req, e := http.NewRequestWithContext(v.ctx, method, v.base()+path, bytes.NewReader(data))
	if e != nil {
		return response{}, invalid
	}
	if auth != "" {
		if strings.HasPrefix(auth, "__Host-") {
			req.Header.Set("Cookie", auth)
		} else {
			req.Header.Set("Authorization", "Bearer "+auth)
		}
	}
	if content != "" {
		req.Header.Set("Content-Type", content)
	}
	if method == "POST" {
		req.Header.Set("Origin", v.base())
	}
	if e = v.checkHTTP(method, v.base()+path, auth, data); e != nil {
		return response{}, e
	}
	v.dispatched = true
	r, e := client.Do(req)
	if e != nil {
		return response{}, uncertain
	}
	defer r.Body.Close()
	b, e := io.ReadAll(io.LimitReader(r.Body, 1<<20+1))
	if e != nil || len(b) > 1<<20 || r.Header.Get("Content-Encoding") != "" || r.StatusCode >= 300 && r.StatusCode != 401 {
		return response{}, uncertain
	}
	return response{r.StatusCode, r.Header, b}, nil
}
func (v siteHTTP) page(path, cookie string) ([]byte, error) {
	r, e := v.exchange("GET", path, cookie, "", nil)
	typ, _, _ := strings.Cut(strings.ToLower(r.headers.Get("Content-Type")), ";")
	if e != nil || r.status != 200 || len(r.headers.Values("Set-Cookie")) != 0 || typ != "text/html" || !utf8.Valid(r.body) {
		return nil, uncertain
	}
	return r.body, nil
}

type page struct {
	origin
	Path       string `json:"path"`
	Button     string `json:"button,omitempty"`
	Follow     string `json:"follow,omitempty"`
	Screenshot bool   `json:"screenshot,omitempty"`
	Alias      string `json:"alias,omitempty"`
	Disclosure string `json:"disclosure_sha256,omitempty"`
}

func otherPlan(j job, p action.Plan, w *broker) (action.Plan, execute, error) {
	switch j.Operation {
	case "siwe", "siwe-nonce":
		return walletPlan(j, p, w)
	case "prepaid-buy", "prepaid-renew", "prepaid-quote":
		return registrarPlan(j, p)
	case "browse", "observe-public":
	default:
		return vendorPlan(j, p, w)
	}
	var x page
	if parse(j.Args, &x) != nil || j.Credential != "" || j.Maximum != 0 || !x.ok() || !sitePath(x.Path) || x.Follow == "" && x.Button != "" || x.Follow != "" && (!sitePath(x.Follow) || !opaque.MatchString(x.Button)) {
		return p, nil, invalid
	}
	p.Capability = "6.1"
	if j.Operation == "observe-public" {
		if !label.MatchString(x.Alias) || !digest.MatchString(x.Disclosure) || x.Screenshot {
			return p, nil, invalid
		}
		p.Capability = "6.7"
	} else if x.Alias != "" || x.Disclosure != "" {
		return p, nil, invalid
	}
	return p, func(s *session) (any, error) {
		v := siteHTTP{s, x.origin}
		path := x.Path
		b, e := v.page(path, "")
		if e != nil {
			return nil, e
		}
		if x.Follow != "" {
			out, e := s.run(s.ctx, v.base()+path, b, object{"operation": "link", "button": x.Button})
			next := obj(out["submission"])
			path = x.Follow
			if e != nil || next["method"] != "GET" || next["body"] != "" || next["url"] != v.base()+path {
				return nil, uncertain
			}
			b, e = v.page(path, "")
			if e != nil {
				return nil, e
			}
		}
		out, e := s.run(s.ctx, v.base()+path, b, object{"operation": "public", "screenshot": x.Screenshot})
		if e != nil || s.check() != nil {
			return nil, uncertain
		}
		if x.Screenshot {
			img, e := base64.StdEncoding.DecodeString(str(out["png"]))
			if e != nil || !bytes.HasPrefix(img, []byte("\x89PNG\r\n\x1a\n")) {
				return nil, uncertain
			}
		}
		if x.Alias != "" {
			text := str(out["text"])
			if len(text) == 0 || len(text) > 4000 || hash(text) != x.Disclosure {
				return nil, uncertain
			}
			return object{"id": s.id, "alias": x.Alias, "expires": j.Expires, "excerpt": text, "document_sha256": hash(string(b))}, nil
		}
		out["document_sha256"] = hash(string(b))
		return out, nil
	}, nil
}

func cookie(r response, name string) (string, int64, error) {
	if len(r.headers.Values("Set-Cookie")) != 1 {
		return "", 0, uncertain
	}
	cs := (&http.Response{Header: r.headers}).Cookies()
	if len(cs) != 1 {
		return "", 0, uncertain
	}
	c := cs[0]
	if c.Name != name || c.Value == "" || !c.HttpOnly || !c.Secure || c.Path != "/" || c.Domain != "" || c.MaxAge <= 0 || c.MaxAge > 86400 || c.SameSite != http.SameSiteLaxMode && c.SameSite != http.SameSiteStrictMode || len(c.Unparsed) > 0 || c.Valid() != nil {
		return "", 0, uncertain
	}
	return c.Name + "=" + c.Value, time.Now().Unix() + int64(c.MaxAge), nil
}
