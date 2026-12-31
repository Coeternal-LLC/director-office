// Command observe records one observation, signed by GitHub's OIDC token for this Actions run
// (go/internal/observe), and keeps a copy of GitHub's token keys beside the observations.
//
//	observe -repo <log repo dir> -observer <name> -what <file.json>
//
// The file holds one JSON object: what was observed. The line goes to
// observations/<name>/YYYY-MM-DD.jsonl, chained to that observer's previous line. The job needs
// `permissions: id-token: write`.
//
// Exit status: 0 recorded; 1 not recorded; 2 usage or input error.
package observecmd

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/Coeternal-LLC/director-office/go/internal/observe"
)

func Main() {
	repo := flag.String("repo", "", "log repo clone")
	observer := flag.String("observer", "", "observer name, e.g. chain")
	whatPath := flag.String("what", "", "JSON object file: what was observed")
	flag.Parse()
	if *repo == "" || *observer == "" || *whatPath == "" {
		fmt.Fprintln(os.Stderr, "usage: observe -repo <log repo dir> -observer <name> -what <file.json>")
		os.Exit(2)
	}
	b, err := os.ReadFile(*whatPath)
	var what map[string]any
	if err == nil {
		err = json.Unmarshal(b, &what)
	}
	if err != nil || what == nil {
		fmt.Fprintln(os.Stderr, "observe: -what must be a JSON object file:", err)
		os.Exit(2)
	}
	for _, k := range []string{"schema", "observer", "time", "prev_sha256"} {
		if _, taken := what[k]; taken {
			fmt.Fprintf(os.Stderr, "observe: %q is set by the observation itself\n", k)
			os.Exit(2)
		}
	}
	line, err := observe.Record(*repo, *observer, what, observe.GitHubToken)
	if err != nil {
		fmt.Fprintln(os.Stderr, "observation not recorded:", err)
		os.Exit(1)
	}
	observe.SaveJWKS(*repo)
	h, _ := observe.Hash(line.Observation)
	fmt.Printf("observed as %s: %s\n", *observer, h)
}
