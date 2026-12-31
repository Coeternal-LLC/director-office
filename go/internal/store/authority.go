package store

import (
	"bytes"
	"errors"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

// The application keeps canonical public bytes. It never opens the authority's
// journal for writing or uses a caller's mutable map as recorded evidence.
type Authority interface {
	Commit(entry.Entry) (entry.Entry, error)
	Read(int) ([]entry.Entry, int, error) // transfers ownership of decoded JSON to the store
}

func FromCore(a Authority) (*Store, error) {
	s := &Store{core: a}
	return s, s.refresh()
}
func (s *Store) refresh() error {
	if s.core == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		start := len(s.lines)
		rows, total, err := s.core.Read(start)
		if err != nil {
			return err
		}
		if total < start+len(rows) || (total > start && len(rows) == 0) {
			return errors.New("inconsistent core snapshot")
		}
		for _, e := range rows {
			seq, ok := entry.Int(e["seq"])
			if !ok || seq != len(s.lines) {
				return errors.New("unexpected journal position")
			}
			b, err := jcs.Encode(e)
			if err != nil {
				return err
			}
			s.entries = append(s.entries, e)
			s.lines = append(s.lines, b)
		}
		if len(s.lines) == total {
			return nil
		}
	}
}

func (s *Store) CheckedAll() ([]entry.Entry, error) {
	if err := s.refresh(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	rows := make([]entry.Entry, len(s.entries))
	for i, e := range s.entries {
		rows[i] = snapshot(e).(entry.Entry)
	}
	return rows, nil
}

// Store retains JSON decoded at admission. Own every mutable container on
// return, sharing only immutable scalars (notably signatures and receipts).
func snapshot(v any) any {
	switch x := v.(type) {
	case map[string]any:
		y := make(map[string]any, len(x))
		for k, u := range x {
			y[k] = snapshot(u)
		}
		return y
	case []any:
		y := make([]any, len(x))
		for i, u := range x {
			y[i] = snapshot(u)
		}
		return y
	default:
		return x
	}
}
func (s *Store) Commit(e entry.Entry) (entry.Entry, error) {
	if s.core == nil {
		return nil, errors.New("no authority attached")
	}
	return s.core.Commit(e)
}
func (s *Store) Managed() bool { return s.core != nil }
func copyLines(lines [][]byte) [][]byte {
	result := make([][]byte, len(lines))
	for i, b := range lines {
		result[i] = bytes.Clone(b)
	}
	return result
}
