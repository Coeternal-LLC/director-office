package store

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAppendReopenAndTornLine(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := s.Append(map[string]any{"seq": float64(i), "note": "x"}); err != nil {
			t.Fatal(err)
		}
	}
	if s.Len() != 3 || s.Last()["seq"] != float64(2) || len(s.Lines(1, 10)) != 2 || len(s.Lines(5, 10)) != 0 {
		t.Fatalf("len %d last %v", s.Len(), s.Last())
	}
	// A crash mid-write leaves a line with no newline; reopening cuts it off.
	path := filepath.Join(dir, "entries.jsonl")
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"seq":3,"no`)
	f.Close()
	s2, err := Open(dir)
	if err != nil || s2.Len() != 3 {
		t.Fatalf("reopen: %v len %d", err, s2.Len())
	}
	if err := s2.Append(map[string]any{"seq": float64(3)}); err != nil {
		t.Fatal(err)
	}
	s3, err := Open(dir)
	if err != nil || s3.Len() != 4 {
		t.Fatalf("after torn line: %v len %d", err, s3.Len())
	}
	// A corrupt line in the middle is an error, not silently skipped.
	os.WriteFile(path, []byte("{\"seq\":0}\nnot json\n{\"seq\":1}\n"), 0o600)
	if _, err := Open(dir); err == nil {
		t.Fatal("corrupt middle line accepted")
	}
}
