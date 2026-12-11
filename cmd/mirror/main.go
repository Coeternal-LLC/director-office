// Command mirror copies new company log entries from a running office into a clone of the public
// log repo. See internal/mirror.
//
//	mirror [-signatures=true] [-observe <name>] -source <office URL> -repo <log repo dir>
//
// With -observe, it also records whether it found the office up (internal/observe), signed by
// GitHub's OIDC token for this Actions run; that needs `permissions: id-token: write`.
//
// Exit status: 0 copied or nothing new; 1 the repo or the source failed the check;
// 2 usage or I/O error; 3 the source could not be reached.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/Coeternal-LLC/director-office/internal/entry"
	"github.com/Coeternal-LLC/director-office/internal/mirror"
	"github.com/Coeternal-LLC/director-office/internal/observe"
)

func main() {
	source := flag.String("source", "", "office base URL")
	repo := flag.String("repo", "", "log repo clone")
	sigs := flag.Bool("signatures", true, "require valid signatures by attested keys")
	observer := flag.String("observe", "", "record whether the office was up, as this observer, signed by GitHub")
	flag.Parse()
	if *source == "" || *repo == "" {
		fmt.Fprintln(os.Stderr, "usage: mirror [-observe <name>] -source <office URL> -repo <log repo dir>")
		os.Exit(2)
	}
	code, result := run(*source, *repo, *sigs)
	if *observer != "" {
		probe := observe.Probe(*source)
		what := map[string]any{"office": probe, "mirror": map[string]any{"exit": float64(code), "result": result}}
		if _, err := observe.Record(*repo, *observer, what, observe.GitHubToken); err != nil {
			fmt.Fprintln(os.Stderr, "observation not recorded:", err)
			if code == 0 {
				code = 2
			}
		} else {
			fmt.Printf("observed: office reachable=%v\n", probe["reachable"])
		}
		saveJWKS(*repo)
	}
	os.Exit(code)
}

// run mirrors entries and private files; it returns the exit status and a one-line result.
func run(source, repo string, sigs bool) (int, string) {
	fresh, err := mirror.Run(source, repo, sigs)
	var check *mirror.CheckError
	var unreachable *mirror.UnreachableError
	msg := ""
	switch {
	case errors.As(err, &check):
		fmt.Fprintln(os.Stderr, "refusing to mirror:", err)
		return 1, "refused: the source failed the check"
	case errors.As(err, &unreachable):
		fmt.Fprintln(os.Stderr, err)
		return 3, "office unreachable"
	case err != nil:
		fmt.Fprintln(os.Stderr, err)
		return 2, "error"
	case len(fresh) == 0:
		msg = "nothing new"
	default:
		last := fresh[len(fresh)-1]
		seq, _ := entry.Int(last["seq"])
		msg = fmt.Sprintf("mirrored %d new entries, through seq %d (%s)", len(fresh), seq, entry.Str(last["entry_sha256"]))
	}
	fmt.Println(msg)
	added, err := mirror.RunPrivate(source, repo)
	switch {
	case errors.As(err, &check):
		fmt.Fprintln(os.Stderr, "refusing a private file:", err)
		return 1, msg + "; refused a private file"
	case err != nil:
		fmt.Fprintln(os.Stderr, "private files:", err)
		return 2, msg + "; private files failed"
	case len(added) > 0:
		fmt.Printf("copied %d private files: seqs %v\n", len(added), added)
		msg += fmt.Sprintf("; copied %d private files", len(added))
	}
	return 0, msg
}

// saveJWKS keeps a copy of GitHub's current token keys beside the observations when it changed,
// so tokens stay checkable after GitHub rotates its keys.
func saveJWKS(repo string) {
	r, err := (&http.Client{Timeout: 30 * time.Second}).Get(observe.GitHubJWKS)
	if err != nil {
		return
	}
	defer r.Body.Close()
	b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil || r.StatusCode != 200 {
		return
	}
	if _, err := observe.ParseJWKS(b); err != nil {
		return
	}
	dir := filepath.Join(repo, "observations", "github-jwks")
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	for _, f := range files {
		if old, err := os.ReadFile(f); err == nil && string(old) == string(b) {
			return
		}
	}
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, time.Now().UTC().Format("2006-01-02T150405Z")+".json"), b, 0o644)
}
