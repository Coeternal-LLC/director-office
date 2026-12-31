package entry

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

// Parse reads one entry from JSON.
func Parse(b []byte) (Entry, error) {
	v, err := jcs.Decode(b)
	if err != nil {
		return nil, err
	}
	e, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("entry is not a JSON object")
	}
	return e, nil
}

// ReadJSONL reads entries, one per line, skipping blank lines.
func ReadJSONL(r io.Reader) ([]Entry, error) {
	var out []Entry
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 1<<20), 1<<30)
	for n := 1; sc.Scan(); n++ {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		e, err := Parse(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		out = append(out, e)
	}
	return out, sc.Err()
}

// Load reads a log from an entries.jsonl file or a log repo (entries/**/*.json), in seq order.
func Load(path string) ([]Entry, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return ReadJSONL(f)
	}
	var out []Entry
	root := filepath.Join(path, "entries")
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == root && os.IsNotExist(err) {
				return fs.SkipDir
			}
			return err
		}
		if d.IsDir() || !strings.HasSuffix(p, ".json") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		e, err := Parse(b)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		out = append(out, e)
		return nil
	})
	sort.SliceStable(out, func(i, j int) bool {
		a, _ := Int(out[i]["seq"])
		b, _ := Int(out[j]["seq"])
		return a < b
	})
	return out, err
}

// RepoPath is where an entry lives in the public log repo: entries/YYYY/MM/DD/<seq>-<hash12>.json,
// dated by recorded_at.
func RepoPath(e Entry) string {
	seq, _ := Int(e["seq"])
	rec := Str(e["recorded_at"])
	if len(rec) < 10 {
		rec = "0000-00-00"
	}
	day := strings.ReplaceAll(rec[:10], "-", "/")
	h := Str(e["entry_sha256"])
	if len(h) > 12 {
		h = h[:12]
	}
	return filepath.Join("entries", filepath.FromSlash(day), fmt.Sprintf("%06d-%s.json", seq, h))
}
