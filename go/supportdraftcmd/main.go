// Package supportdraftcmd checks one private, opened support case offline.
// The CLI has no connection to an inbox, a supplier, or a model.
package supportdraftcmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/Coeternal-LLC/director-office/go/internal/correspondence"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

var (
	withheld = errors.New("draft withheld, inspect the private assignment and input files")
	offline  = errors.New("connected drafting disabled without a core permit operation")
	usage    = errors.New("usage: support-draft DIR plan | review | review-model MODEL")
)

func Main() {
	result, err := run(os.Args[1:], time.Now())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	output, err := jcs.Marshal(result)
	if err != nil {
		fmt.Fprintln(os.Stderr, withheld)
		os.Exit(1)
	}
	fmt.Println(string(output))
}

// Only fixed names under the pinned directory are opened. Never send a
// caller-supplied path, provider error, or source text to stdout or stderr.
func read(root *os.Root, name string) ([]byte, error) {
	// os.Root may resolve symlinks whose targets stay inside the root.
	// Reject them explicitly and compare the opened inode with the entry.
	candidate, err := root.Lstat(name)
	if err != nil || !candidate.Mode().IsRegular() {
		return nil, withheld
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, withheld
	}
	defer f.Close()
	const limit = 65536
	st, err := f.Stat()
	if err != nil || !os.SameFile(candidate, st) || !st.Mode().IsRegular() || st.Size() >= limit || st.Mode().Perm()&0077 != 0 {
		return nil, withheld
	}
	unix, ok := st.Sys().(*syscall.Stat_t)
	if !ok || unix.Nlink != 1 {
		return nil, withheld
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil || len(raw) >= limit || !utf8.Valid(raw) {
		return nil, withheld
	}
	return raw, nil
}

func document(root *os.Root, name string) (map[string]any, error) {
	raw, err := read(root, name)
	if err != nil {
		return nil, withheld
	}
	v, err := jcs.Decode(raw)
	doc, ok := v.(map[string]any)
	if err != nil || !ok {
		return nil, withheld
	}
	return doc, nil
}

func write(root *os.Root, name string, value any) error {
	raw, err := jcs.Marshal(value)
	if err != nil {
		return withheld
	}
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return withheld
	}
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err != nil || closeErr != nil {
		return withheld
	}
	dir, err := root.Open(".")
	if err != nil {
		return withheld
	}
	defer dir.Close()
	if dir.Sync() != nil {
		return withheld
	}
	return nil
}

func run(args []string, now time.Time) (map[string]any, error) {
	if len(args) < 2 {
		return nil, usage
	}
	dir, mode := args[0], args[1]
	switch mode {
	case "--connected":
		return nil, offline
	case "plan", "review":
		if len(args) != 2 {
			return nil, usage
		}
	case "review-model":
		if len(args) != 3 || args[2] == "" {
			return nil, usage
		}
	default:
		return nil, usage
	}
	st, err := os.Lstat(dir)
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return nil, withheld
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, withheld
	}
	defer root.Close()
	pinned, err := root.Stat(".")
	if err != nil || !os.SameFile(st, pinned) || pinned.Mode().Perm()&0077 != 0 {
		return nil, withheld
	}
	brief, err := document(root, "case.json")
	if err != nil {
		return nil, withheld
	}
	if mode == "review" {
		draft, err := document(root, "answer.json")
		if err != nil || correspondence.CheckDraft(brief, draft, now) != nil {
			return nil, withheld
		}
		digest, err := jcs.Hash(draft)
		if err != nil {
			return nil, withheld
		}
		return map[string]any{"draft_sha256": digest, "signed": false, "sent": false}, nil
	}
	facts, err := read(root, "facts.txt")
	if err != nil {
		return nil, withheld
	}
	if mode == "plan" {
		plan, err := correspondence.Plan(brief, string(facts), now)
		if err != nil {
			return nil, withheld
		}
		return plan, nil
	}
	// Only review an already supplied completion. The original command's
	// connected path needs a core-verified grant and single-use reservation.
	call, err := document(root, "call.json")
	if err != nil {
		return nil, withheld
	}
	draft, receipt, err := correspondence.ReviewCompletion(brief, string(facts), args[2], call, now)
	if err != nil {
		return nil, withheld
	}
	for _, name := range []string{"halt", "answer.json", "model-receipt.json"} {
		if _, err := root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return nil, withheld
		}
	}
	if write(root, "model-receipt.json", receipt) != nil || write(root, "answer.json", draft) != nil {
		return nil, withheld
	}
	return map[string]any{"drafted": true, "signed": false, "sent": false}, nil
}
