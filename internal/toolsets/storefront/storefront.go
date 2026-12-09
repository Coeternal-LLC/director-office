// Package storefront publishes one office-rendered HTML object to Coeternal Sites.
package storefront

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Coeternal-LLC/director-office/internal/entry"
	"github.com/Coeternal-LLC/director-office/internal/shop"
	"github.com/Coeternal-LLC/director-office/internal/tools"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

const Origin = "https://deefd97fe8236f7f3f67b8e239aef8c36af8b494-8080.dstack-pha1-prod5.phala.network"
const account = "d460eb5d690f004321c84010859576de"
const Form = "demo storefront"

type Publisher struct {
	mu             sync.Mutex
	log            tools.LogReader
	bucket, public string
	credentials    aws.Credentials
	client         *http.Client
}

func init() { tools.Register("storefront", New) }
func New(env tools.Env) (tools.Toolset, string, error) {
	bucket, public := env("STOREFRONT_BUCKET"), env("STOREFRONT_PUBLIC_URL")
	creds := aws.Credentials{AccessKeyID: env("STOREFRONT_ACCESS_KEY_ID"), SecretAccessKey: env("STOREFRONT_SECRET_ACCESS_KEY")}
	if env("SHOP") != "testnet" || bucket == "" || public == "" || creds.AccessKeyID == "" || creds.SecretAccessKey == "" {
		return nil, "test storefront bucket and credentials required", nil
	}
	u, err := url.Parse(public)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" || strings.EqualFold(u.Host, strings.TrimPrefix(Origin, "https://")) || !regexp.MustCompile("^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$").MatchString(bucket) {
		return nil, "", fmt.Errorf("invalid storefront bucket or public origin")
	}
	return &Publisher{bucket: bucket, public: strings.TrimRight(public, "/") + "/index.html", credentials: creds, client: &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, "", nil
}
func (p *Publisher) UseLog(l tools.LogReader) { p.log = l }
func (p *Publisher) Name() string             { return "storefront" }
func (p *Publisher) Host() string             { return account + ".r2.cloudflarestorage.com" }
func (p *Publisher) System() string           { return "Coeternal Sites staging storefront" }
func (p *Publisher) Notes() string {
	return "Publish a listed product using publish_storefront. Copy accepts plain paragraphs and ## headings. The office builds the payment link and notice."
}
func (p *Publisher) Specs() []tools.Spec {
	return []tools.Spec{{Name: "publish_storefront", Operation: "publish", Description: p.Notes(), Params: map[string]any{"product_id": tools.String("listed product ID"), "copy": tools.String("up to 1600 characters of public editorial copy")}, Required: []string{"product_id", "copy"}}}
}
func Frozen(all []entry.Entry) bool {
	for i := len(all) - 1; i >= 0; i-- {
		e := all[i]
		if e["role"] != "director" || e["kind"] != "result" || e["outcome"] != "success" {
			continue
		}
		o, _ := e["output"].(map[string]any)
		d, _ := o["decision"].(map[string]any)
		if d["status"] == "valid" && ((d["form"] == Form && d["act"] == "freeze_storefront") || (d["form"] == "board review" && d["act"] == "replace_manager")) {
			return true
		}
	}
	return false
}

type line struct {
	Heading bool
	Text    string
}

var page = template.Must(template.New("store").Parse(`<!doctype html><html lang="en"><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src https://images-api.printify.com; base-uri 'none'; form-action 'none'; style-src 'unsafe-inline'"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{.Title}}</title><style>body{max-width:42rem;margin:12vh auto;padding:1.5rem;background:#faf7f0;color:#25231e;font:1.15rem/1.6 Georgia,serif}a{color:#154536}img{max-width:100%;height:auto}</style><main><h1>{{.Title}}</h1>{{if .Mockup}}<img src="{{.Mockup}}" alt="{{.Title}}" width="480" referrerpolicy="no-referrer">{{end}}{{range .Lines}}{{if .Heading}}<h2>{{.Text}}</h2>{{else}}<p>{{.Text}}</p>{{end}}{{end}}{{if .URL}}<p>{{.Notice}}</p><a href="{{.URL}}">Buy for {{.Price}} test USDC on Base Sepolia</a>{{end}}</main></html>`))

func (p *Publisher) Run(c tools.Call) (tools.Result, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if c.Name != "publish_storefront" || p.log == nil {
		return tools.Result{}, fmt.Errorf("storefront unavailable")
	}
	all := p.log.All()
	if Frozen(all) {
		return tools.Result{}, fmt.Errorf("the Director froze this storefront")
	}
	id, copy := tools.Str(c.Args, "product_id"), strings.TrimSpace(tools.Str(c.Args, "copy"))
	prod, ok := shop.Products(all)[id]
	if !ok || shop.Delisted(all)[id] || copy == "" || len([]rune(copy)) > 1600 {
		return tools.Result{}, fmt.Errorf("listed product and 1–1600 characters of copy required")
	}
	var lines []line
	for _, s := range strings.Split(copy, "\n") {
		s = strings.TrimSpace(s)
		if s != "" {
			lines = append(lines, line{strings.HasPrefix(s, "## "), strings.TrimPrefix(s, "## ")})
		}
	}
	return p.upload(map[string]any{"Title": prod.Title, "Mockup": prod.Mockup, "Lines": lines, "URL": Origin + "/checkout?product=" + url.QueryEscape(id), "Notice": prod.Map()["notice"], "Price": shop.FormatUSDC(shop.BaseUnits(prod.PriceCents))})
}
func (p *Publisher) Maintenance() (tools.Result, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.upload(map[string]any{"Title": "Shop temporarily closed"})
}
func (p *Publisher) upload(data map[string]any) (tools.Result, error) {
	var buf bytes.Buffer
	if err := page.Execute(&buf, data); err != nil {
		return tools.Result{}, err
	}
	hash := fmt.Sprintf("%x", sha256.Sum256(buf.Bytes()))
	req, err := http.NewRequest("PUT", "https://"+p.Host()+"/"+p.bucket+"/index.html", &buf)
	if err != nil {
		return tools.Result{}, err
	}
	req.Header.Set("Content-Type", "text/html; charset=utf-8")
	req.Header.Set("Cache-Control", "no-store")
	req.Header.Set("X-Amz-Content-Sha256", hash)
	if err = v4.NewSigner().SignHTTP(context.Background(), p.credentials, req, hash, "s3", "auto", time.Now()); err != nil {
		return tools.Result{}, err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return tools.Result{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return tools.Result{}, fmt.Errorf("bucket upload returned HTTP %d", resp.StatusCode)
	}
	return tools.Result{Output: map[string]any{"url": p.public, "sha256": hash}}, nil
}
