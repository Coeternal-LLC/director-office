package inspectcmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPairRejectsPartialStaleAndDamagedData(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	doc := "<sdnList xmlns=\"" + source + "XML\"><publshInformation><Publish_Date>12/18/2025</Publish_Date><Record_Count>1</Record_Count></publshInformation><sdnEntry><uid>1</uid><lastName>Example</lastName></sdnEntry></sdnList>"
	for _, s := range []string{doc + doc, doc[:len(doc)-3], strings.Replace(doc, "/2025", "/2027", 1), strings.Replace(doc, "<uid>", "<uid>1</uid><uid>", 1), strings.Replace(doc, "Count>1", "Count>2", 1)} {
		if _, err := inspect("sdn.xml", []byte(s), now); err == nil {
			t.Fatal("malformed input")
		}
	}
	fail := false
	calls := 0
	read := func(name string) ([]byte, error) {
		calls++
		if name == names[1] && fail {
			return nil, invalid
		}
		return []byte(doc), nil
	}
	p, err := lists(dir, now, true, read)
	if err != nil || p.State != "current" {
		t.Fatal(err)
	}
	if _, err = lists(dir, now.Add(time.Hour), true, read); err != nil || calls != 2 {
		t.Fatal("restart")
	}
	fail = true
	q, err := lists(dir, now.Add(24*time.Hour), true, read)
	if err == nil || q.State != "incomplete" || q.Lists != p.Lists {
		t.Fatal("partial")
	}
	fail = false
	if _, err = lists(dir, now.Add(24*time.Hour), true, read); err == nil {
		t.Fatal("immediate retry")
	}
	if _, err = lists(dir, now.Add(25*time.Hour), true, read); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, p.Lists[0].SHA256+".xml"), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = lists(dir, now.Add(26*time.Hour), false, read); err == nil {
		t.Fatal("damaged")
	}
}
