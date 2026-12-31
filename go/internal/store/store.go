// Package store keeps the company log as append-only JSONL on the CVM's persistent volume.
// This file is the source of truth; the public log repo is a mirror that copies from it.
package store

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

type Store struct {
	core    Authority
	path    string
	mu      sync.RWMutex
	entries []entry.Entry
	lines   [][]byte // canonical bytes of each entry, as written
}

// Open loads the log. A torn last line (a crash mid-write) is cut off and reported, so the next
// entry is appended to an intact chain.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{path: filepath.Join(dir, "entries.jsonl")}
	raw, err := os.ReadFile(s.path)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	good := 0
	for off := 0; off < len(raw); {
		end := bytes.IndexByte(raw[off:], '\n')
		if end < 0 {
			break // no newline: torn write
		}
		line := raw[off : off+end]
		if len(bytes.TrimSpace(line)) > 0 {
			e, err := entry.Parse(line)
			if err != nil {
				return nil, fmt.Errorf("%s at byte %d: %w", s.path, off, err)
			}
			s.entries = append(s.entries, e)
			s.lines = append(s.lines, append([]byte(nil), line...))
		}
		off += end + 1
		good = off
	}
	if good < len(raw) {
		if err := os.Truncate(s.path, int64(good)); err != nil {
			return nil, fmt.Errorf("cutting torn last line: %w", err)
		}
	}
	return s, nil
}

func (s *Store) Last() entry.Entry {
	e, _ := s.CheckedLast()
	return e
}
func (s *Store) CheckedLast() (entry.Entry, error) {
	if err := s.refresh(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.lines) == 0 {
		return nil, nil
	}
	return snapshot(s.entries[len(s.entries)-1]).(entry.Entry), nil
}

func (s *Store) Len() int {
	if s.refresh() != nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.lines)
}

func (s *Store) All() []entry.Entry {
	rows, _ := s.CheckedAll()
	return rows
}

// Lines returns the stored bytes of entries from seq `from`, at most `limit` of them.
func (s *Store) Lines(from, limit int) [][]byte {
	lines, _, _ := s.Page(from, limit)
	return lines
}

// Page returns bytes and the high-water mark from one checked snapshot.
func (s *Store) Page(from, limit int) ([][]byte, int, error) {
	if err := s.refresh(); err != nil {
		return nil, 0, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := len(s.lines)
	if from < 0 || from >= n {
		return nil, n, nil
	}
	end := n
	if limit > 0 && limit < n-from {
		end = from + limit
	}
	// Bound the clone made before releasing the lock. The first complete
	// row is always returned, even for a larger legacy entry.
	if limit > 0 {
		remaining := 8 << 20
		for i := from; i < end; i++ {
			remaining -= len(s.lines[i]) + 1
			if remaining < 0 && i > from {
				end = i
				break
			}
		}
	}
	return copyLines(s.lines[from:end]), n, nil
}

// Append writes one sealed entry durably (fsync) before it counts as part of the log.
func (s *Store) Append(e entry.Entry) error {
	if s.core != nil {
		return fmt.Errorf("authority owns this journal")
	}
	line, err := jcs.Encode(e)
	if err != nil {
		return err
	}
	owned, err := entry.Parse(line)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(s.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	s.entries = append(s.entries, owned)
	s.lines = append(s.lines, line)
	return nil
}
