package inspectcmd

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"syscall"

	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
	"github.com/Coeternal-LLC/director-office/go/internal/treasury"
)

// Single offline recovery authority, one locked, independently anchored case.
// No implicit first run. A missing journal is an incident, never a reset.
func settlement(dir, pin, head string) (any, error) {
	stat, err := os.Lstat(dir)
	if err != nil || !filepath.IsAbs(dir) || !stat.IsDir() || stat.Mode().Perm()&0077 != 0 || !e.Digest(pin) || !e.Digest(head) {
		return nil, invalid
	}
	lock, err := os.Open(dir)
	if err != nil {
		return nil, invalid
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return nil, invalid
	}
	read := func(file string) ([]byte, error) {
		path := filepath.Join(dir, file)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 8<<20 {
			return nil, invalid
		}
		return os.ReadFile(path)
	}
	var history []treasury.Reservation
	var req e.Request
	book, err := read("journal.json")
	if err != nil || e.Decode(book, &history) != nil || history == nil {
		return nil, invalid
	}
	raw, err := read("request.json")
	if err != nil || len(raw) > 128<<10 || e.Decode(raw, &req) != nil {
		return nil, invalid
	}
	fence, err := read("trading.stop")
	if err != nil || len(fence) == 0 {
		return nil, invalid
	}
	current := func(context.Context, string) error {
		for file, want := range map[string][]byte{"trading.stop": fence, "request.json": raw, "journal.json": book} {
			b, err := read(file)
			if err != nil || !bytes.Equal(b, want) {
				return invalid
			}
		}
		return nil
	}
	o, err := e.Load(func(k string) string {
		return map[string]string{"OFFICE_OBLIGATIONS": filepath.Join(dir, "obligations.json"), "OFFICE_OBLIGATIONS_SHA256": pin}[k]
	}, current)
	if err != nil || o == nil {
		return nil, invalid
	}
	return treasury.Recover(o, history, req, head, e.SHA(fence), func(row treasury.Reservation) error {
		data, err := json.Marshal(append(history, row))
		if err != nil || len(data) > 8<<20 || current(context.Background(), "") != nil || !o.Available() {
			return invalid
		}
		if err = publish(filepath.Join(dir, "journal.json"), data); err != nil {
			return err
		}
		book = data
		return nil
	})
}
