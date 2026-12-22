// Command scitt reads the company record in the terms of the IETF's transparency architecture
// (docs/transparency.md). It changes nothing.
//
//	scitt keys <record>              the office's keys and the software seen holding them
//	scitt check <record>             the log: every statement, every head
//	scitt receipt <record> <entry>   the statement on an entry ("company/12") with its receipt inside, to stdout
//	scitt measure <record>           sizes and times for a log over this record, made in memory with throwaway keys
package scittcmd

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/record"
	"github.com/Coeternal-LLC/director-office/go/internal/scitt"
)

func Main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: scitt keys|check|measure <record> · scitt receipt <record> <entry>")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2], os.Args[3:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(cmd, dir string, rest []string) error {
	es, err := record.Load(dir)
	if err != nil {
		return err
	}
	switch cmd {
	case "keys":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(scitt.OfficeKeys(es))
	case "check":
		s, latest, err := scitt.Open(dir, es)
		if err != nil {
			return err
		}
		fmt.Printf("ok: %d statements, the latest head covers %d, %d entries have none\n",
			s.Log.Size(), latest, len(es)-(s.Log.Size()-1))
		return nil
	case "receipt":
		if len(rest) != 1 {
			return fmt.Errorf("name one entry, such as company/12")
		}
		return receipt(dir, es, rest[0])
	case "measure":
		return measure(es)
	}
	return fmt.Errorf("unknown command %q", cmd)
}

func receipt(dir string, es []entry.Entry, name string) error {
	s, latest, err := scitt.Open(dir, es)
	if err != nil {
		return err
	}
	head, err := os.ReadFile(filepath.Join(dir, "log", "heads", fmt.Sprintf("%06d.cose", latest)))
	if err != nil {
		return err
	}
	for i, stmt := range s.Log.Statements {
		if about, err := scitt.Describe(stmt); err != nil || about.Subject != name {
			continue
		}
		r, err := s.Log.Receipt(head, i)
		if err != nil {
			return err
		}
		out, err := scitt.Transparent(stmt, r)
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(out)
		return err
	}
	return fmt.Errorf("%s has no statement in the log", name)
}

func measure(es []entry.Entry) error {
	seed := func() []byte { b := make([]byte, 32); rand.Read(b); return b }
	writer, _ := scitt.NewKey(seed())
	logKey, _ := scitt.NewKey(seed())
	l := &scitt.Log{}
	var stmtBytes, fileBytes int
	start := time.Now()
	for _, e := range es {
		_, file, err := scitt.About(e)
		if err != nil {
			return err
		}
		stmt, err := scitt.ForEntry(writer, e)
		if err != nil {
			return err
		}
		if _, err := l.Register(stmt); err != nil {
			return err
		}
		fileBytes += len(file)
		stmtBytes += len(stmt)
	}
	made := time.Since(start)
	start = time.Now()
	head, err := l.Head(logKey, "measure", time.Now())
	if err != nil {
		return err
	}
	headTime := time.Since(start)
	var sizes []int
	receipts := make([][]byte, l.Size())
	start = time.Now()
	for i := range receipts {
		if receipts[i], err = l.Receipt(head, i); err != nil {
			return err
		}
		full, _ := scitt.Transparent(l.Statements[i], receipts[i])
		sizes = append(sizes, len(full))
	}
	receiptTime := time.Since(start)
	start = time.Now()
	for i, r := range receipts {
		_, file, _ := scitt.About(es[i])
		if _, err := scitt.CheckStatement(l.Statements[i], writer.Public, file); err != nil {
			return err
		}
		if _, _, err := scitt.CheckReceipt(r, l.Statements[i], logKey.Public); err != nil {
			return err
		}
	}
	checkTime := time.Since(start)
	growth, err := l.Growth(head, l.Size()/2)
	if err != nil {
		return err
	}
	slices.Sort(sizes)
	n := len(es)
	fmt.Printf("entries                    %d, %d bytes\n", n, fileBytes)
	fmt.Printf("statements                 %d bytes, %d each on average\n", stmtBytes, stmtBytes/n)
	fmt.Printf("head                       %d bytes, one signature for every receipt at this size\n", len(head))
	fmt.Printf("statement with receipt     %d bytes median, %d largest\n", sizes[n/2], sizes[n-1])
	fmt.Printf("proof the log only grew    %d bytes, from %d to %d\n", len(growth), l.Size()/2, l.Size())
	fmt.Printf("making all statements      %v\n", made)
	fmt.Printf("making the head            %v\n", headTime)
	fmt.Printf("making all receipts        %v\n", receiptTime)
	fmt.Printf("checking all of them       %v, %v each\n", checkTime, checkTime/time.Duration(n))
	return nil
}
