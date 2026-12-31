package directorbrowser

import (
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

// Snapshot offers only disclosures already fetched through an Office
// reservation. No direct, recursive writer call or vendor access is possible.
// Reread the independent release file at tool use to honor withdrawal.
type Snapshot struct {
	Path      string
	Permitted func() bool
}
type publication = map[string]any

func (s *Snapshot) Pages(rows []entry.Entry, decision int) map[string]publication {
	if s == nil || s.Permitted == nil || !s.Permitted() || !filepath.IsAbs(s.Path) || decision < 0 || decision >= len(rows) {
		return nil
	}
	d, ok := intent(rows[decision], "decide")
	if !ok || d.Seq != decision || rows[decision]["action"] != "Director call" {
		return nil
	}
	st, e := os.Lstat(s.Path)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 256<<10 {
		return nil
	}
	b, e := os.ReadFile(s.Path)
	if e != nil {
		return nil
	}
	value, e := jcs.Decode(b)
	if e != nil {
		return nil
	}
	items, ok := value.([]any)
	if !ok || len(items) > 32 {
		return nil
	}
	now := time.Now().Unix()
	out := map[string]publication{}
	for _, v := range items {
		r, _ := v.(publication)
		id, name := entry.Str(r["id"]), entry.Str(r["alias"])
		expires, _ := entry.Int(r["expires"])
		excerpt := entry.Str(r["excerpt"])
		if !alias.MatchString(name) || !digest(id) || out[name] != nil || !digest(entry.Str(r["document_sha256"])) || len(r) != 5 || len(excerpt) == 0 || len(excerpt) > 4000 {
			return nil
		}
		if int64(expires) <= now {
			continue
		}
		h, err := jcs.Hash(r)
		if err != nil {
			return nil
		}
		reserved := -1
		for i, row := range rows[:decision] {
			if row["system"] != "operations" || row["role"] != "service" {
				continue
			}
			in, _ := row["input"].(publication)
			if in["id"] == id && row["kind"] == "intent" && row["action"] == "reserve" && in["company"] == "spirit" && in["capability"] == "6.7" && in["operation"] == "observe-public" {
				reserved = i
			}
			if reserved < 0 || row["kind"] != "result" || row["action"] != "outcome" || row["outcome"] != "success" {
				continue
			}
			ref, _ := row["refers_to"].(publication)
			seq, ok := entry.Int(ref["seq"])
			result, _ := row["output"].(publication)
			if ok && seq == reserved && ref["relation"] == "completes" && result["id"] == id && result["receipt_sha256"] == h {
				out[name] = publication{"source": "untrusted reviewed snapshot", "receipt_sha256": h, "record_seq": i, "excerpt": excerpt}
				break
			}
		}
	}
	return out
}
func (s *Snapshot) Names(rows []entry.Entry, decision int) []string {
	var names []string
	for name := range s.Pages(rows, decision) {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
