package supportdraftcmd

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/correspondence"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

type doc = map[string]any

var now = time.Date(2033, 3, 4, 1, 59, 0, 0, time.UTC)

func save(t *testing.T, dir, name string, raw []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), raw, 0600); err != nil {
		t.Fatal(err)
	}
}
func jsonFile(t *testing.T, dir, name string, v any) {
	t.Helper()
	raw, err := jcs.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	save(t, dir, name, raw)
}

func fixture(t *testing.T) string {
	t.Helper()
	h := t.TempDir()
	if err := os.Chmod(h, 0700); err != nil {
		t.Fatal(err)
	}
	b := doc{"schema": "coeternal.assigned-case/v1", "case": "private-id", "task": "returns", "brief": "brief-id", "holder": "current-holder", "topic": "return", "expires_at": "2033-03-04T02:00:00Z", "untrusted_text": "How do I return the shirt?"}
	jsonFile(t, h, "case.json", b)
	save(t, h, "facts.txt", []byte("Ask what happened."))
	messages, err := correspondence.Prepare(b, "Ask what happened.", now)
	if err != nil {
		t.Fatal(err)
	}
	req := doc{"model": "assigned", "messages": messages}
	digest, err := jcs.Hash(req)
	if err != nil {
		t.Fatal(err)
	}
	jsonFile(t, h, "call.json", doc{"model": "assigned", "request_body": req, "request_sha256": digest, "http_status": 200, "response": doc{
		"model": "assigned", "choices": []any{doc{"finish_reason": "stop", "message": doc{"content": "What happened to the shirt?"}}}}})
	return h
}

func TestPrivateOfflineReview(t *testing.T) {
	home := fixture(t)
	plan, err := run([]string{home, "plan"}, now)
	if err != nil || len(plan) != 3 || plan["messages_sha256"] != "b63607dd712be64f5c6661a08f0fd3e994367c9b17614d0fa2e22d441319a379" {
		t.Fatal("wrong plan", err)
	}
	if _, err := run([]string{home, "--connected"}, now); !errors.Is(err, offline) {
		t.Fatal("connected mode enabled")
	}
	if _, err := run([]string{home, "review-model", "other"}, now); err == nil {
		t.Fatal("unmatched model")
	}
	save(t, home, "facts.txt", []byte("Change"))
	if _, err := run([]string{home, "review-model", "assigned"}, now); err == nil {
		t.Fatal("different facts accepted")
	}
	save(t, home, "facts.txt", []byte("Ask what happened."))
	result, err := run([]string{home, "review-model", "assigned"}, now)
	if err != nil || result["drafted"] != true || result["sent"] != false || result["signed"] != false || len(result) != 3 {
		t.Fatal("failed offline draft", err)
	}
	check, err := run([]string{home, "review"}, now)
	if err != nil || check["draft_sha256"] != "58415623f2bbcc96cfd909b412883456d682f8ee381ad8f61f38c3f5f4c34e21" || len(check) != 3 {
		t.Fatal("different holder draft", err)
	}
	for _, name := range []string{"answer.json", "model-receipt.json"} {
		st, err := os.Lstat(filepath.Join(home, name))
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
			t.Fatal("insecure output", err)
		}
	}
	if _, err := run([]string{home, "review-model", "assigned"}, now); err == nil {
		t.Fatal("output overwritten")
	}
	if _, err := run([]string{home, "review"}, now.Add(time.Minute)); err == nil {
		t.Fatal("expired brief accepted")
	}
	names, err := os.ReadDir(home)
	if err != nil || len(names) != 5 {
		t.Fatal("unexpected extra files")
	}
	for _, name := range names {
		if strings.HasSuffix(name.Name(), ".sig") || strings.HasSuffix(name.Name(), ".attempt") {
			t.Fatal("signature or authorization state created")
		}
	}
}

func TestWithheldFilesAndNoSensitiveFailures(t *testing.T) {
	for _, kind := range []string{"public-dir", "public-file", "link", "hardlink", "halt", "oversize", "duplicate", "bad-utf8", "old-result"} {
		t.Run(kind, func(t *testing.T) {
			home := fixture(t)
			caseFile := filepath.Join(home, "case.json")
			var err error
			switch kind {
			case "public-dir":
				err = os.Chmod(home, 0750)
			case "public-file":
				err = os.Chmod(caseFile, 0640)
			case "hardlink":
				err = os.Link(caseFile, filepath.Join(home, "other"))
			case "link":
				if err = os.Rename(caseFile, filepath.Join(home, "other")); err == nil {
					err = os.Symlink("other", caseFile)
				}
			case "halt":
				save(t, home, "halt", nil)
			case "oversize":
				save(t, home, "call.json", []byte(strings.Repeat(" ", 65536)))
			case "duplicate":
				save(t, home, "call.json", []byte(`{"private-data":1,"private-data":2}`))
			case "bad-utf8":
				save(t, home, "facts.txt", []byte{0xff})
			case "old-result":
				save(t, home, "answer.json", []byte("private-data"))
			}
			if err != nil {
				t.Fatal(err)
			}
			result, err := run([]string{home, "review-model", "assigned"}, now)
			if result != nil || !errors.Is(err, withheld) {
				t.Fatal("unexpected result or unsanitized error", err)
			}
			if _, err := os.Lstat(filepath.Join(home, "model-receipt.json")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unreviewed receipt")
			}
		})
	}
}
