package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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

func TestSnapshotsDoNotAlias(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	item := map[string]any{"customer": "original"}
	if err = s.Append(map[string]any{"records": []any{item}}); err != nil {
		t.Fatal(err)
	}
	item["customer"] = "input"
	first := s.All()[0]["records"].([]any)[0].(map[string]any)
	if first["customer"] != "original" {
		t.Fatal("retained input")
	}
	first["customer"] = "output"
	if s.All()[0]["records"].([]any)[0].(map[string]any)["customer"] != "original" {
		t.Fatal("shared output")
	}
}

func BenchmarkRecordSnapshot(b *testing.B) {
	for _, n := range []int{32, 512, 2048} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			s := new(Store)
			// Signature-sized payloads, no cryptographic or disk operations.
			for i := 0; i < n; i++ {
				e := map[string]any{"seq": float64(i), "signatures": []any{map[string]any{"sig": strings.Repeat("a", 10500)}}}
				raw, err := json.Marshal(e)
				if err != nil {
					b.Fatal(err)
				}
				s.lines = append(s.lines, raw)
				s.entries = append(s.entries, e)
			}
			b.ResetTimer()
			for b.Loop() {
				if len(s.All()) != n {
					b.Fatal(n)
				}
			}
		})
	}
}

func TestByteBoundedPage(t *testing.T) {
	s := Store{lines: [][]byte{make([]byte, 5<<20), make([]byte, 4<<20), make([]byte, 9<<20)}}
	for i := range s.lines {
		rows, count, err := s.Page(i, 10000)
		if err != nil || count != 3 || len(rows) != 1 || len(rows[0]) != len(s.lines[i]) {
			t.Fatal(i, count, len(rows), err)
		}
		rows[0][0] = 42
		if s.lines[i][0] != 0 {
			t.Fatal("page alias")
		}
	}
}
