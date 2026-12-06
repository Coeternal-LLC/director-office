// Command mirror copies new company log entries from a running office into a clone of the public
// log repo. See internal/mirror.
//
//	mirror [-signatures=true] -source <office URL> -repo <log repo dir>
//
// Exit status: 0 copied or nothing new; 1 the repo or the source failed the check;
// 2 usage or I/O error; 3 the source could not be reached.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/Coeternal-LLC/director-office/internal/entry"
	"github.com/Coeternal-LLC/director-office/internal/mirror"
)

func main() {
	source := flag.String("source", "", "office base URL")
	repo := flag.String("repo", "", "log repo clone")
	sigs := flag.Bool("signatures", true, "require valid signatures by attested keys")
	flag.Parse()
	if *source == "" || *repo == "" {
		fmt.Fprintln(os.Stderr, "usage: mirror -source <office URL> -repo <log repo dir>")
		os.Exit(2)
	}
	fresh, err := mirror.Run(*source, *repo, *sigs)
	var check *mirror.CheckError
	var unreachable *mirror.UnreachableError
	switch {
	case errors.As(err, &check):
		fmt.Fprintln(os.Stderr, "refusing to mirror:", err)
		os.Exit(1)
	case errors.As(err, &unreachable):
		fmt.Fprintln(os.Stderr, err)
		os.Exit(3)
	case err != nil:
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	case len(fresh) == 0:
		fmt.Println("nothing new")
	default:
		last := fresh[len(fresh)-1]
		seq, _ := entry.Int(last["seq"])
		fmt.Printf("mirrored %d new entries, through seq %d (%s)\n", len(fresh), seq, entry.Str(last["entry_sha256"]))
	}
	added, err := mirror.RunPrivate(*source, *repo)
	switch {
	case errors.As(err, &check):
		fmt.Fprintln(os.Stderr, "refusing a private file:", err)
		os.Exit(1)
	case err != nil:
		fmt.Fprintln(os.Stderr, "private files:", err)
		os.Exit(2)
	case len(added) > 0:
		fmt.Printf("copied %d private files: seqs %v\n", len(added), added)
	}
}
