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
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.entries) == 0 {
		return nil
	}
	return s.entries[len(s.entries)-1]
}

func (s *Store) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.entries)
}

func (s *Store) All() []entry.Entry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]entry.Entry(nil), s.entries...)
}

// Lines returns the stored bytes of entries from seq `from`, at most `limit` of them.
func (s *Store) Lines(from, limit int) [][]byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if from < 0 || from >= len(s.lines) {
		return nil
	}
	end := len(s.lines)
	if limit > 0 && from+limit < end {
		end = from + limit
	}
	return append([][]byte(nil), s.lines[from:end]...)
}

// Append writes one sealed entry durably (fsync) before it counts as part of the log.
func (s *Store) Append(e entry.Entry) error {
	line, err := jcs.Encode(e)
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
	s.entries = append(s.entries, e)
	s.lines = append(s.lines, line)
	return nil
}
