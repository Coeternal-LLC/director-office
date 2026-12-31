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
	Read(int) ([]entry.Entry, int, error)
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
	rows := make([]entry.Entry, len(s.lines))
	for i, b := range s.lines {
		e, err := entry.Parse(b)
		if err != nil {
			return nil, err
		}
		rows[i] = e
	}
	return rows, nil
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
