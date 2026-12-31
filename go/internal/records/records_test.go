package records

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/Coeternal-LLC/director-office/go/internal/action"
	c "github.com/Coeternal-LLC/director-office/go/internal/correspondence"
	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/private"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
)

type fake func(*http.Request) (*http.Response, error)

func (f fake) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }
func response(s string) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(s))}, nil
}
func encode(v any) []byte {
	b, err := jcs.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
func job(op, id string, body any, roles ...string) e.Job {
	now := time.Date(2033, 3, 4, 1, 59, 0, 0, time.UTC)
	o := &e.Office{Profile: e.Profile{Company: "spirit", Project: "orders", Account: "support", Keys: map[string]string{}, Routes: map[string]json.RawMessage{}}, Clock: func() time.Time { return now }, Pin: e.SHA([]byte("fixture")), Available: func() bool { return true }, Check: func(context.Context, string) error { return nil }}
	r := e.Request{ID: id, Op: op, Body: encode(body)}
	for _, role := range roles {
		pub, sk, err := ed25519.GenerateKey(nil)
		if err != nil {
			panic(err)
		}
		o.Keys[role] = signing.PublicKeyLine(pub, "")
		p := e.Proof{Role: role, Issued: now.Unix(), Until: now.Unix() + 60, Record: e.SHA([]byte(role))}
		statement, _ := o.Statement(r, p)
		p.Signature = signing.SSHSign(sk, "coeternal-office-obligation-v1", encode(statement))
		r.Proofs = append(r.Proofs, p)
	}
	return e.Job{Request: r, Office: o, Context: context.Background(), Run: func(p action.Plan, send func(string) (any, error)) (any, error) { return send(p.Key) }}
}
func TestMailCases(t *testing.T) {
	const mid = "00000000-aaaa-bbbb-cccc-123456789abc"
	const scan = "%PDF-1.7\nsynthetic scan"
	const original = "How do I return the shirt?"
	key, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	box := mailbox{"support@spirit.test", "accounts@spirit.test", "legal@spirit.test", key.Recipient().String(), []string{"files.resend.com"}}
	raw := encode(box)
	sendCount := 0
	src := object{"id": mid, "text": original, "from": "buyer@example.test", "message_id": "<thread@example.test>", "to": []string{box.Support}, "headers": object{}, "raw": object{"download_url": "https://files.resend.com/file?temp=safe", "expires_at": "2033-03-04T02:00:00Z"}}
	r := records{func(k string) string { return k }, &http.Client{Transport: fake(func(q *http.Request) (*http.Response, error) {
		if q.URL.Host == "files.resend.com" {
			if q.Header.Get("Authorization") != "" {
				t.Fatal("credential escaped")
			}
			if q.URL.Path == "/scan" {
				return response(scan)
			}
			return response("original")
		}
		if q.URL.Host != "api.resend.com" {
			t.Fatal("wrong host")
		}
		if strings.Contains(q.URL.Path, "/attachments/") {
			return response(string(encode(link{"https://files.resend.com/scan?ticket=1", time.Date(2033, 3, 4, 2, 0, 0, 0, time.UTC)})))
		}
		if q.Method == "GET" {
			return response(string(encode(src)))
		}
		sendCount++
		var v object
		if q.URL.Path != "/emails" || q.Header.Get("Authorization") != "Bearer "+sender || q.Header.Get("Idempotency-Key") == "" || json.NewDecoder(q.Body).Decode(&v) != nil || v["from"] != box.Support || string(encode(v["to"])) != "[\"buyer@example.test\"]" {
			t.Fatal("wrong send")
		}
		return response(string(encode(object{"id": mid})))
	})}}
	inbox := job("receive", mid, nil)
	inbox.Routes["mail"] = raw
	archived, err := r.mail(inbox)
	if err != nil {
		t.Fatal(err)
	}
	snap := archived.(object)
	recovered, err := private.Open([]byte(snap["ciphertext"].(string)), key)
	if err != nil || e.SHA(encode(recovered)) != snap["sha256"] {
		t.Fatal("recovery", err)
	}
	attachment := object{"id": mid, "size": len(scan), "content_type": "application/pdf"}
	src["attachments"] = []object{attachment}
	src["to"] = []string{box.Notices}
	packet, err := r.mail(inbox)
	if err != nil || packet.(object)["protected"] != true || packet.(object)["notices"] != true {
		t.Fatal("notice", err)
	}
	opened, err := private.Open([]byte(packet.(object)["ciphertext"].(string)), key)
	if err != nil || !strings.Contains(string(encode(opened)), base64.StdEncoding.EncodeToString([]byte(scan))) {
		t.Fatal("missing scan", err)
	}
	attachment["content_type"] = "image/png"
	if _, err = r.mail(inbox); err == nil {
		t.Fatal("mislabeled file")
	}
	delete(src, "attachments")
	src["to"] = []string{box.Support}
	originalLink := src["raw"]
	src["raw"] = object{"download_url": "https://unapproved.resend.com/file?token=bad", "expires_at": "2033-03-04T02:00:00Z"}
	if _, err = r.mail(inbox); err == nil {
		t.Fatal("unpinned host")
	}
	src["raw"] = originalLink
	for _, template := range []string{"individual_reply", "return_help"} {
		cc := c.Case{Reference: mid, Sender: "buyer@example.test", MessageID: "<thread@example.test>", Topic: "return", BodySHA256: e.SHA([]byte(original)), OriginalText: original}
		rc := c.ReplyContext{Principal: "Spirit", Account: "support", Support: box.Support, Holder: "sam", Task: "return", Recipient: cc.Sender, CaseRef: mid, Template: template}
		var brief, draft object
		roles := []string{"assignment", "disclosure"}
		if template == "individual_reply" {
			rc.BriefRef = "one"
			brief = object{"schema": "coeternal.assigned-case/v1", "case": mid, "task": "return", "holder": "sam", "brief": "one", "topic": "return", "expires_at": "2033-03-04T02:00:00Z", "untrusted_text": original}
			draft = object{"schema": "coeternal.correspondence-draft/v1", "case": mid, "task": "return", "holder": "sam", "brief": "one", "text": "What happened to the shirt?"}
			roles = append(roles, "holder_sam")
		}
		p, err := c.PreviewReply(rc, cc, brief, draft, inbox.Clock())
		if err != nil {
			t.Fatal(err)
		}
		j := job("reply", p.Logical, object{"Case": cc, "Context": rc, "Brief": brief, "Draft": draft, "Archive": snap["sha256"], "Reviewed": p.MessageSHA256}, roles...)
		j.Routes["mail"] = raw
		if _, err = r.mail(j); err != nil {
			t.Fatal(template, err)
		}
		src["headers"] = object{"Reply-To": "other@example.test"}
		if _, err = r.mail(j); err == nil {
			t.Fatal("redirected recipient")
		}
		src["headers"] = object{}
		j.Proofs = j.Proofs[:1]
		if _, err = r.mail(j); err == nil {
			t.Fatal("missing disclosure")
		}
	}
	for _, event := range []string{"shipped", "exception"} {
		logical, _ := jcs.Hash([]string{"spirit", "support", "one", event})
		j := job("notice", logical, object{"Order": "one", "Recipient": "buyer@example.test", "Event": event, "Receipt": e.SHA([]byte(event))}, "orders", "fulfillment")
		j.Routes["mail"] = raw
		if _, err = r.mail(j); err != nil {
			t.Fatal(err)
		}
	}
	if sendCount != 4 {
		t.Fatalf("sent %d", sendCount)
	}
}

func TestArchiveRoundTrip(t *testing.T) {
	env := map[string]string{"ARCHIVE_WRITE_ID": "testwriter", "ARCHIVE_WRITE_SECRET": "testsecret", "ARCHIVE_READ_ID": "testreader", "ARCHIVE_READ_SECRET": "testsecret"}
	var stored []byte
	r := records{func(k string) string { return env[k] }, &http.Client{Transport: fake(func(q *http.Request) (*http.Response, error) {
		if q.Method == "PUT" {
			if q.Header.Get("If-None-Match") != "*" || !strings.Contains(q.Header.Get("Authorization"), "testwriter") {
				t.Fatal("overwrite possible")
			}
			stored, _ = io.ReadAll(q.Body)
			return response("")
		}
		if !strings.Contains(q.Header.Get("Authorization"), "testreader") {
			t.Fatal("same credential")
		}
		return response(string(stored))
	})}}
	holder, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	b := bucket{strings.Repeat("0", 32), "bucket", holder.Recipient().String()}
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	req, err := r.r2(t.Context(), b, strings.Repeat("a", 64), []byte("example"), now)
	if err != nil || !strings.HasSuffix(req.Header.Get("Authorization"), "945e4bc2abd792e8d996dc176ea5d028f9c07477728fa76718c735543998a7f9") {
		t.Fatal("R2 fixture")
	}
	record := object{"fact": "private order"}
	head, hash := e.SHA([]byte("head")), e.SHA(encode(record))
	id := e.SHA([]byte("spirit/" + head + "/" + hash))
	body := object{"Digest": hash, "Head": head, "Record": record}
	j := job("archive", id, body, "custodian", "records")
	j.Routes["archive"] = encode(b)
	if _, err := r.archive(j); err != nil || strings.Contains(string(stored), "private order") {
		t.Fatal("write", err)
	}
	body["Record"] = nil
	j = job("recover", id, body, "custodian", "delivery")
	j.Routes["archive"] = encode(b)
	out, err := r.archive(j)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte(out.(object)["ciphertext"].(string))
	opened, err := private.Open(data, holder)
	if err != nil || opened["company"] != "spirit" || opened["head"] != head || e.SHA(encode(opened["record"])) != hash {
		t.Fatal("archive recovery", err)
	}
	j.Company = "creator"
	if _, err = r.archive(j); err == nil {
		t.Fatal("cross-company read")
	}
}

func TestWorkScopeAndReadback(t *testing.T) {
	p := repo{"Acme", "work", "repo", 7, time.Date(2033, 3, 4, 2, 15, 0, 0, time.UTC), "board", "field", "category", []string{"done"}}
	count := 1
	writes := 0
	status := "open"
	r := records{func(k string) string { return k }, &http.Client{Transport: fake(func(req *http.Request) (*http.Response, error) {
		if req.Header.Get("Authorization") != "Bearer "+installation || req.URL.Host != "api.github.com" {
			t.Fatal("wrong host")
		}
		switch req.URL.Path {
		case "/installation/repositories":
			return response(string(encode(object{"total_count": count, "repositories": []object{{"full_name": "Acme/work", "id": 7, "node_id": "repo", "private": false, "disabled": false, "archived": false}}})))
		case "/repos/Acme/work/contents/office-docs/notes.md":
			var v object
			json.NewDecoder(req.Body).Decode(&v)
			if req.Method != "PUT" || v["branch"] != "office-work" || v["sha"] != strings.Repeat("a", 40) {
				t.Fatal("unconditional edit")
			}
			writes++
			return response(string(encode(object{"content": object{"path": "office-docs/notes.md", "sha": strings.Repeat("b", 40)}})))
		case "/repos/Acme/work/issues":
			writes++
			return response(`{"title":"Public task","body":"sample","number":1,"repository_url":"https://api.github.com/repos/Acme/work"}`)
		case "/graphql":
			b, _ := io.ReadAll(req.Body)
			if strings.Contains(string(b), "updateProjectV2ItemFieldValue") {
				writes++
				status = "done"
				return response(`{"data":{"updateProjectV2ItemFieldValue":{"projectV2Item":{"id":"task"}}}}`)
			}
			if strings.Contains(string(b), "createDiscussion") {
				writes++
				return response(`{"data":{"createDiscussion":{"discussion":{"id":"d","title":"Public task","body":"sample","category":{"id":"category"},"repository":{"id":"repo"}}}}}`)
			}
			return response(`{"data":{"node":{"id":"task","project":{"id":"board"},"content":{"number":1,"repository":{"id":"repo"}},"fieldValues":{"nodes":[{"optionId":"` + status + `","field":{"id":"field"}}]}}}}`)
		}
		t.Fatal("unassigned path")
		return nil, e.Denied
	})}}
	do := func(op string, w work, ok bool) {
		t.Helper()
		j := job(op, "task", w, "project", "disclosure")
		j.Routes["github"] = encode(p)
		if _, err := r.work(j); (err == nil) != ok {
			t.Fatal(op, err)
		}
	}
	w := work{Name: "notes", Previous: strings.Repeat("a", 40), Text: "public"}
	do("write_document", w, true)
	w.Name = "../secret"
	do("write_document", w, false)
	w = work{Title: "Public task", Text: "sample"}
	do("new_issue", w, true)
	w.Source = e.SHA([]byte("approved"))
	do("report", w, true)
	do("post", w, true)
	w = work{Item: "task", Number: 1, Selection: "done"}
	do("status", w, true)
	w.Selection = "other"
	do("status", w, false)
	count = 2
	do("new_issue", work{Title: "Public task", Text: "sample"}, false)
	if writes != 5 {
		t.Fatal("extra dispatch")
	}
}

func TestReleaseOnlyApprovedImageMoves(t *testing.T) {
	const prefix = "ghcr.io/coeternal-llc/director-office@sha256:"
	old, next := strings.Repeat("a", 64), strings.Repeat("b", 64)
	before, after := prefix+old, prefix+next
	base, commit := old[:40], next[:40]
	branch := "ship/pin-" + next[:12]
	env := func(k string) string { return k }
	writes := 0
	changed := false
	r := records{env, &http.Client{Transport: fake(func(req *http.Request) (*http.Response, error) {
		path := strings.TrimPrefix(req.URL.RequestURI(), "/repos/"+releaseRepo)
		if req.Header.Get("Authorization") != "Bearer "+shipToken {
			t.Fatal("credential")
		}
		var out any
		half := func(ref, sha string) object {
			return object{"sha": sha, "ref": ref, "repo": object{"full_name": releaseRepo}}
		}
		switch path {
		case "/actions/runs/1":
			out = object{"repository": object{"id": 100}, "head_sha": base, "head_branch": "main", "conclusion": "success", "status": "completed", "path": ".github/workflows/ship.yml"}
		case "/git/ref/heads/main":
			out = object{"object": object{"sha": base}}
		case "/commits/" + branch:
			out = object{"sha": commit, "parents": []object{{"sha": base}}, "files": []object{{"filename": compose, "status": "modified", "additions": 1, "deletions": 1}}}
		case "/contents/" + compose + "?ref=" + base, "/contents/" + compose + "?ref=" + commit:
			content := before
			if strings.HasSuffix(path, commit) {
				content = after
				if changed {
					content += "\nother: changed"
				}
			}
			out = object{"encoding": "base64", "content": base64.StdEncoding.EncodeToString([]byte(content))}
		case "/pulls", "/pulls/7":
			if path == "/pulls" {
				writes++
			}
			out = object{"number": 7, "state": "open", "base": half("main", base), "head": half(branch, commit), "mergeable": true, "mergeable_state": "clean"}
		case "/pulls/7/merge":
			var v object
			if req.Method != "PUT" || json.NewDecoder(req.Body).Decode(&v) != nil || v["sha"] != commit {
				t.Fatal("unbound merge")
			}
			writes++
			out = object{"merged": true, "sha": old[:40]}
		default:
			t.Fatal(path)
		}
		return response(string(encode(out)))
	})}}
	for _, op := range []string{"release_open", "release_merge"} {
		p := pin{base, commit, next, old, e.SHA([]byte(before)), e.SHA([]byte(after)), 0, 1}
		if op == "release_merge" {
			p.Pull = 7
		}
		j := job(op, commit, p, "creator", "verifier", "handoff")
		j.Company = "creator"
		j.Routes["release"] = encode(object{"Repository": 100, "Until": j.Clock().Add(time.Minute), "Credential": e.SHA([]byte(shipToken))})
		changed = true
		if _, err := r.release(j); err == nil {
			t.Fatal("extra change")
		}
		changed = false
		if _, err := r.release(j); err != nil {
			t.Fatal(op, err)
		}
	}
	if writes != 2 {
		t.Fatal("unexpected write")
	}
}
