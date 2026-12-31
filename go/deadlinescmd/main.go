// Package deadlinescmd renders a schedule without opening a live Office.
package deadlinescmd

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/core"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

const maxBytes = 32 << 20

func readFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxBytes {
		return nil, errors.New("file exceeds the core frame size")
	}
	return b, nil
}

func run(args []string, w io.Writer) error {
	if len(args) != 2 && len(args) != 3 {
		return errors.New("usage: deadlines obligations.json YYYY-MM-DD [signed-office.jsonl]")
	}
	if _, err := time.Parse(time.DateOnly, args[1]); err != nil {
		return err
	}
	raw, err := readFile(args[0])
	if err != nil {
		return err
	}
	seed, err := jcs.Decode(raw)
	if err != nil {
		return err
	}
	var rows []entry.Entry
	if len(args) == 3 {
		b, err := readFile(args[2])
		if err != nil {
			return err
		}
		lines := bufio.NewScanner(bytes.NewReader(b))
		lines.Buffer(nil, maxBytes)
		for lines.Scan() {
			row, err := entry.Parse(lines.Bytes())
			if err != nil {
				return fmt.Errorf("invalid entry at line %d", len(rows)+1)
			}
			rows = append(rows, row)
		}
		if err := lines.Err(); err != nil {
			return err
		}
		if len(rows) == 0 {
			return errors.New("empty signed log")
		}
	}
	view, err := core.Calendar(seed, args[1], rows)
	if err != nil {
		return fmt.Errorf("calendar inspection: %w", err)
	}
	view["coverage"] = "Schedule preview only. Independently confirm source, deadlines, signer authority and any outside proofs."
	out := json.NewEncoder(w)
	out.SetIndent("", "  ")
	return out.Encode(view)
}
func Main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
