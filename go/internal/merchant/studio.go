package merchant

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"image/png"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"

	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/action"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

// Each generated design is one immutable, digest-named private object.
// Only approved private actions can retrieve it or disclose it to Printify.
type studio struct{ dir, model, key, url string }
type artwork struct {
	Model   string `json:"model"`
	Prompt  string `json:"prompt"`
	At      int64  `json:"at"`
	Request string `json:"request"`
	SHA     string `json:"sha256"`
	PNG     []byte `json:"png"`
}
type artRequest struct {
	Action       string `json:"action"`
	Nonce        string `json:"nonce"`
	Design       string `json:"design,omitempty"`
	PublicPrompt string `json:"public_prompt,omitempty"`
	Model        string `json:"model,omitempty"`
}

func openStudio(env func(string) string) (*studio, error) {
	d := &studio{env("MERCHANT_ART_DIR"), env("MERCHANT_ART_MODEL"), env("MERCHANT_ART_KEY"), "https://openrouter.ai/api/v1/images"}
	if d.dir == "" && d.key == "" && d.model == "" {
		return nil, nil
	}
	st, err := os.Lstat(d.dir)
	if err != nil || !filepath.IsAbs(d.dir) || !st.IsDir() || st.Mode().Perm() != 0700 {
		return nil, denied
	}
	if d.key != "" || d.model != "" {
		if d.key == "" || strings.ContainsAny(d.key, " \t\n\r") || len(d.model) > 120 || !regexp.MustCompile(`^[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+$`).MatchString(d.model) {
			return nil, denied
		}
		for _, legacy := range []string{"DESIGN_OPENROUTER_KEY", "OPENROUTER_API_KEY", "MERCHANT_PRINTIFY_TOKEN", "MERCHANT_STRIPE_KEY"} {
			if d.key == env(legacy) {
				return nil, denied
			}
		}
	}
	return d, nil
}
func hashBytes(b []byte) string { sum := sha256.Sum256(b); return hex.EncodeToString(sum[:]) }
func (d *studio) art(ctx context.Context, raw json.RawMessage, run action.Run) (any, error) {
	var q artRequest
	if d == nil || !exact(raw, &q) || !slug.MatchString(q.Nonce) {
		return nil, denied
	}
	p := action.Plan{Capability: "2.1", Company: "spirit", Account: "art", Operation: q.Action, Payload: q}
	if q.Action == "generate" {
		if d.key == "" || q.Model != d.model || len(q.PublicPrompt) > 3000 || strings.TrimSpace(q.PublicPrompt) == "" || q.Design != "" {
			return nil, denied
		}
		p.Account, p.Amount, p.Unit = q.Model, 1, "requests"
		p.Key, _ = jcs.Hash([]string{"coeternal/art/v1", q.Nonce})
	} else if q.PublicPrompt != "" || q.Model != "" || q.Action == "preview" && !digest.MatchString(q.Design) || q.Action == "designs" && q.Design != "" {
		return nil, denied
	}
	return run(p, func(id string) (any, error) {
		switch q.Action {
		case "generate":
			return d.generate(ctx, id, q.PublicPrompt)
		case "preview":
			return d.load(q.Design)
		case "designs":
			entries, err := os.ReadDir(d.dir)
			if err != nil {
				return nil, denied
			}
			names := []string{}
			for _, e := range entries {
				if n, ok := strings.CutSuffix(e.Name(), ".json"); ok && digest.MatchString(n) && e.Type().IsRegular() {
					names = append(names, n)
				}
			}
			return names, nil
		default:
			return nil, denied
		}
	})
}
func (d *studio) load(name string) (artwork, error) {
	var a artwork
	if d == nil || !digest.MatchString(name) {
		return a, denied
	}
	p := filepath.Join(d.dir, name+".json")
	st, err := os.Lstat(p)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() > 24<<20 {
		return a, denied
	}
	b, err := os.ReadFile(p)
	if err != nil || hashBytes(b) != name || json.Unmarshal(b, &a) != nil || hashBytes(a.PNG) != a.SHA {
		return artwork{}, denied
	}
	return a, nil
}
func (d *studio) generate(ctx context.Context, id, prompt string) (any, error) {
	body, _ := json.Marshal(object{"model": d.model, "prompt": prompt, "response_format": "b64_json", "output_format": "png", "n": 1})
	r, err := http.NewRequestWithContext(ctx, "POST", d.url, bytes.NewReader(body))
	if err != nil {
		return nil, denied
	}
	r.Header.Set("Authorization", "Bearer "+d.key)
	r.Header.Set("Content-Type", "application/json")
	c := &http.Client{Timeout: 90 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if action.Check(ctx, id) != nil {
		return nil, denied
	}
	resp, err := c.Do(r)
	if err != nil {
		return nil, uncertain
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 24<<20+1))
	if err != nil || resp.StatusCode != 200 || len(raw) > 24<<20 {
		return nil, uncertain
	}
	v, err := jcs.Decode(raw)
	parsed, _ := v.(object)
	data, _ := parsed["data"].([]any)
	if err != nil || len(data) != 1 {
		return nil, uncertain
	}
	row, _ := data[0].(object)
	encoded, _ := row["b64_json"].(string)
	source, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(source) > 16<<20 || bytes.Contains(source, []byte("acTL")) {
		return nil, uncertain
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(source))
	if err != nil || cfg.Width > 4096 || cfg.Height > 4096 {
		return nil, uncertain
	}
	raster, err := png.Decode(bytes.NewReader(source))
	var buf bytes.Buffer
	if err != nil || png.Encode(&buf, raster) != nil || buf.Len() > 16<<20 {
		return nil, uncertain
	}
	a := artwork{d.model, prompt, time.Now().Unix(), id, hashBytes(buf.Bytes()), buf.Bytes()}
	b, err := json.Marshal(a)
	if err != nil {
		return nil, uncertain
	}
	name := hashBytes(b)
	f, err := os.CreateTemp(d.dir, ".creating-")
	if err != nil {
		return nil, uncertain
	}
	defer os.Remove(f.Name())
	_, e := f.Write(b)
	sync, close := f.Sync(), f.Close()
	if e != nil || sync != nil || close != nil || os.Link(f.Name(), filepath.Join(d.dir, name+".json")) != nil {
		return nil, uncertain
	}
	directory, err := os.Open(d.dir)
	if err != nil {
		return nil, uncertain
	}
	defer directory.Close()
	if directory.Sync() != nil {
		return nil, uncertain
	}
	return object{"design": name, "sha256": a.SHA, "at": a.At, "model": a.Model, "prompt_sha256": hashBytes([]byte(prompt))}, nil
}
