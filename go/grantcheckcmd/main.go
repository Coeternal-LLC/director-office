// Package grantcheckcmd reports gaps in a draft Sites token template.
// It cannot issue tokens, evaluate a real grant, or authorize changes.
package grantcheckcmd

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"syscall"
)

const maxBytes = 256 << 10

func Main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, out, stderr io.Writer) int {
	if len(args) != 1 && !(len(args) == 2 && args[1] == "--strict") {
		fmt.Fprintln(stderr, "usage: grant-check <token-template.json> [--strict]")
		return 1
	}
	// Avoid exposing pathnames and parsing errors that could contain
	// credentials. Refuse devices, FIFOs, and symlinks.
	file, err := os.OpenFile(args[0], os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		fmt.Fprintln(stderr, "cannot read template")
		return 1
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		fmt.Fprintln(stderr, "expected a regular template file")
		return 1
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		fmt.Fprintln(stderr, "cannot read template")
		return 1
	}
	result, err := report(raw)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	if enc.Encode(result) != nil {
		fmt.Fprintln(stderr, "cannot write report")
		return 1
	}
	if len(args) == 2 && result["recommendation"] == "withhold" {
		return 2
	}
	return 0
}
