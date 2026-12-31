// Package mirror copies new company log entries from a running office into a clone of the public
// log repo, one file per entry: entries/YYYY/MM/DD/<seq>-<hash12>.json in a plain company log, or
// the record layout (docs/record.md) once the repo is a company record (has record.json). In a
// record the mirror only adds company entries; operator entries are the operators' own.
//
// Nothing is written unless the whole log, existing files plus new entries, passes the same
// check as `verify -signatures`: an intact hash chain that continues from what the repo already
// holds, and valid signatures by keys the log's own attestations name. The mirror is only a
// courier: it can delay or withhold entries, but it cannot change one without detection.
package mirror

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/feed"
	"github.com/Coeternal-LLC/director-office/go/internal/leaks"
	"github.com/Coeternal-LLC/director-office/go/internal/record"
)

// Errors that callers tell apart.
type (
	CheckError       struct{ Problems []string } // the repo or the source failed the check
	UnreachableError struct{ Err error }         // the office could not be reached
)

func (e *CheckError) Error() string       { return strings.Join(e.Problems, "\n") }
func (e *UnreachableError) Error() string { return "source unreachable: " + e.Err.Error() }

// Pretty is the repo's file format: indented JSON with sorted keys. Verifiers recompute hashes
// from the parsed values, so layout does not matter.
func Pretty(e entry.Entry) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	err := enc.Encode(e)
	return b.Bytes(), err
}

// load reads the repo's company entries, and in a record every entry.
func load(repo string) (company, all []entry.Entry, isRecord bool, err error) {
	if !record.IsRecord(repo) {
		company, err = entry.Load(repo)
		return company, company, false, err
	}
	all, err = record.Load(repo)
	if err != nil {
		return nil, nil, true, err
	}
	return record.Chains(all)[record.Company], all, true, nil
}

// path is where an entry goes in this repo.
func path(e entry.Entry, isRecord bool) (string, error) {
	if isRecord {
		return record.Path(e)
	}
	return entry.RepoPath(e), nil
}

// Run copies entries the repo is missing and returns them.
func Run(source, repo string, requireSignatures bool) ([]entry.Entry, error) {
	have, all, isRecord, err := load(repo)
	if err != nil {
		return nil, fmt.Errorf("reading repo: %w", err)
	}
	if isRecord {
		if p := record.Verify(all, false); len(p) > 0 {
			return nil, &CheckError{append([]string{"the record already fails its check:"}, p...)}
		}
	}
	if p := entry.VerifyChain(have, requireSignatures); len(p) > 0 {
		return nil, &CheckError{append([]string{"the repo already fails its check:"}, p...)}
	}
	fresh, err := feed.Fetch(source, len(have))
	if err != nil {
		return nil, &UnreachableError{err}
	}
	if len(fresh) == 0 {
		return nil, nil
	}
	if p := entry.VerifyChain(append(have, fresh...), requireSignatures); len(p) > 0 {
		return nil, &CheckError{append([]string{"the source's entries fail the check:"}, p...)}
	}
	// Nothing that leaks personal data is published (go/internal/leaks). A signed entry cannot be
	// changed, so a leaking one stops the mirror until a person decides what to do.
	allow, err := leaks.LoadAllow(repo)
	if err != nil {
		return nil, err
	}
	allow.AllowAttested(append(have, fresh...))
	var found []string
	for _, e := range fresh {
		rel, err := path(e, isRecord)
		if err != nil {
			return nil, &CheckError{[]string{fmt.Sprintf("company seq %v: %v", e["seq"], err)}}
		}
		for _, f := range leaks.Scan(rel, e, allow) {
			found = append(found, f.String())
		}
	}
	if len(found) > 0 {
		return nil, &CheckError{append([]string{"refusing to publish entries that leak personal data:"}, found...)}
	}
	for _, e := range fresh {
		rel, _ := path(e, isRecord)
		out := filepath.Join(repo, rel)
		b, err := Pretty(e)
		if err == nil {
			err = os.MkdirAll(filepath.Dir(out), 0o755)
		}
		if err == nil {
			err = os.WriteFile(out, b, 0o644)
		}
		if err != nil {
			return nil, fmt.Errorf("writing %s: %w", out, err)
		}
	}
	return fresh, nil
}

// PrivateDir is where the company's private files go in the repo: private/company/<seq>.age.
const PrivateDir = "private/company"

// RunPrivate copies the office's private files that the repo lacks. They are encrypted to the
// record's readers, so the mirror cannot check what they say, only that each is an age file and
// belongs to an entry the repo already holds; readers check the rest (go/internal/private.Check).
// An existing file is never replaced.
func RunPrivate(source, repo string) (added []int, err error) {
	have, _, _, err := load(repo)
	if err != nil {
		return nil, err
	}
	hc := &http.Client{Timeout: 2 * time.Minute}
	base := strings.TrimRight(source, "/")
	r, err := hc.Get(base + "/private")
	if err != nil {
		return nil, &UnreachableError{err}
	}
	defer r.Body.Close()
	if r.StatusCode == http.StatusNotFound {
		return nil, nil // an office without private files
	}
	var list struct{ Seqs []int }
	if err := json.NewDecoder(r.Body).Decode(&list); err != nil {
		return nil, fmt.Errorf("private file list: %w", err)
	}
	for _, seq := range list.Seqs {
		if seq < 0 || seq >= len(have) {
			continue // its entry is not mirrored yet; next run
		}
		out := filepath.Join(repo, PrivateDir, fmt.Sprintf("%06d.age", seq))
		if _, err := os.Stat(out); err == nil {
			continue
		}
		fr, err := hc.Get(fmt.Sprintf("%s/private/%d", base, seq))
		if err != nil {
			return added, &UnreachableError{err}
		}
		b, err := io.ReadAll(io.LimitReader(fr.Body, 64<<20))
		fr.Body.Close()
		if err != nil || fr.StatusCode != http.StatusOK {
			return added, fmt.Errorf("private file %d: HTTP %d %v", seq, fr.StatusCode, err)
		}
		if !bytes.HasPrefix(b, []byte("-----BEGIN AGE ENCRYPTED FILE-----")) {
			return added, &CheckError{[]string{fmt.Sprintf("private file %d is not an armored age file", seq)}}
		}
		if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
			return added, err
		}
		if err := os.WriteFile(out, b, 0o644); err != nil {
			return added, err
		}
		added = append(added, seq)
	}
	return added, nil
}
