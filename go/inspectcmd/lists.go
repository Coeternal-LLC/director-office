package inspectcmd

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
)

const source = "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/"
const distribution = "wc2h-sls-prod-public-published.s3.us-gov-west-1.amazonaws.com"
const maxList = 96 << 20

var names = [2]string{"sdn.xml", "consolidated.xml"}

type export struct {
	File, Published, SHA256 string
	Entries                 int
}
type pair struct {
	Attempt, Complete time.Time
	State             string
	Lists             [2]export
}

func download(file string) ([]byte, error) {
	h := &http.Client{Timeout: 90 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(req *http.Request, prev []*http.Request) error {
		u := req.URL
		if len(prev) != 1 || u.Scheme != "https" || u.Host != distribution || u.User != nil || u.Fragment != "" || !strings.HasPrefix(u.Path, "/Published/") || !strings.EqualFold(path.Base(u.Path), file) {
			return invalid
		}
		return nil
	}}
	req, err := http.NewRequest("GET", source+file, nil)
	if err != nil {
		return nil, invalid
	}
	req.Header.Set("User-Agent", "Coeternal-Office/1 public-list-collector")
	res, err := h.Do(req)
	if err != nil {
		return nil, invalid
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, invalid
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, maxList+1))
	if err != nil || len(b) > maxList {
		return nil, invalid
	}
	return b, nil
}

func inspect(file string, b []byte, now time.Time) (export, error) {
	var out export
	if len(b) > maxList || bytes.Contains(b, []byte("<!DOCTYPE")) {
		return out, invalid
	}
	var doc struct {
		XMLName xml.Name `xml:"https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/XML sdnList"`
		Info    []struct {
			Date  []string `xml:"Publish_Date"`
			Count []int    `xml:"Record_Count"`
		} `xml:"publshInformation"`
		Rows []struct {
			ID   []int64 `xml:"uid"`
			Name string  `xml:"lastName"`
		} `xml:"sdnEntry"`
	}
	d := xml.NewDecoder(bytes.NewReader(b))
	if d.Decode(&doc) != nil || len(doc.Info) != 1 || len(doc.Info[0].Date) != 1 || len(doc.Info[0].Count) != 1 || len(doc.Rows) == 0 || doc.Info[0].Count[0] != len(doc.Rows) {
		return out, invalid
	}
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		text, ok := tok.(xml.CharData)
		if err != nil || !ok || len(bytes.TrimSpace(text)) != 0 {
			return out, invalid
		}
	}
	day, err := time.Parse("01/02/2006", doc.Info[0].Date[0])
	if err != nil || day.After(now) {
		return out, invalid
	}
	ids := make(map[int64]bool, len(doc.Rows))
	for _, row := range doc.Rows {
		if len(row.ID) != 1 || row.ID[0] <= 0 || ids[row.ID[0]] || strings.TrimSpace(row.Name) == "" {
			return out, invalid
		}
		ids[row.ID[0]] = true
	}
	return export{file, day.Format(time.DateOnly), e.SHA(b), len(ids)}, nil
}

// An interrupted attempt leaves the prior pair recoverable but unusable for
// a freshness claim. A scheduler can run refresh hourly, including on reboot.
func lists(dir string, now time.Time, refresh bool, fetch func(string) ([]byte, error)) (pair, error) {
	var p pair
	stat, err := os.Lstat(dir)
	if err != nil || !stat.IsDir() || stat.Mode().Perm()&0077 != 0 {
		return p, invalid
	}
	f, err := os.Open(dir)
	if err != nil {
		return p, err
	}
	defer f.Close()
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return p, invalid
	}
	file := filepath.Join(dir, "lists.json")
	if raw, err := os.ReadFile(file); err == nil {
		if e.Decode(raw, &p) != nil || p.Attempt.After(now) || p.Complete.After(p.Attempt) {
			return p, invalid
		}
	} else if !os.IsNotExist(err) {
		return p, err
	}
	if p.State == "current" && now.Sub(p.Complete) < 24*time.Hour {
		for i, l := range p.Lists {
			if !e.Digest(l.SHA256) || l.File != names[i] {
				return p, invalid
			}
			b, err := os.ReadFile(filepath.Join(dir, l.SHA256+".xml"))
			if err != nil || e.SHA(b) != l.SHA256 {
				return p, invalid
			}
		}
		return p, nil
	}
	if !refresh || now.Sub(p.Attempt) < time.Hour {
		return p, invalid
	}
	save := func(state string) error {
		p.State = state
		b, err := json.Marshal(p)
		if err != nil {
			return err
		}
		return publish(file, b)
	}
	p.Attempt = now
	if err = save("incomplete"); err != nil {
		return p, err
	}
	var next [2]export
	for i, name := range names {
		b, err := fetch(name)
		if err != nil {
			return p, invalid
		}
		l, err := inspect(name, b, now)
		if err != nil || l.Published < p.Lists[i].Published {
			return p, invalid
		}
		if err = publish(filepath.Join(dir, l.SHA256+".xml"), b); err != nil {
			return p, err
		}
		next[i] = l
	}
	p.Complete, p.Lists = now, next
	err = save("current")
	return p, err
}
