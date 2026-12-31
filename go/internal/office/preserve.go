package office

import (
	"errors"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/private"
	"os"
	"path/filepath"
)

// Save keeps a sealed, durable opening. Ancillary material is never served by
// /private/{seq}. Before a public append the final position is still unknown.
func (p *PrivateFiles) Save(kind string, value map[string]any) (string, error) {
	if p == nil || len(p.Recipients) == 0 {
		return "", errors.New("no evidence recipients")
	}
	key, err := jcs.Hash(value)
	if err != nil {
		return "", err
	}
	dir := p.Dir
	if kind != "" {
		dir = filepath.Join(dir, kind)
	}
	path := filepath.Join(dir, key+".age")
	return path, p.write(path, value)
}

func (p *PrivateFiles) write(path string, value map[string]any) error {
	payload, err := private.Seal(value, p.Recipients)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".sealed-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(payload); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	for _, name := range []string{dir, filepath.Dir(dir)} {
		d, e := os.Open(name)
		if e != nil {
			return e
		}
		err = d.Sync()
		d.Close()
		if err != nil {
			return err
		}
	}
	return nil
}
