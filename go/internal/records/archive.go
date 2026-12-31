package records

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"regexp"
	"time"

	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/private"
)

type bucket struct{ Account, Name, Recipient string }

var account = regexp.MustCompile("^[a-f0-9]{32}$")
var bucketName = regexp.MustCompile("^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$")

// Fixed-path AWS Signature v4 for R2. Every write is create-only. No
// caller-supplied paths, query parameters, redirects or shared credentials.
func (r records) r2(ctx context.Context, b bucket, key string, body []byte, now time.Time) (*http.Request, error) {
	if !account.MatchString(b.Account) || !bucketName.MatchString(b.Name) || !e.Digest(key) {
		return nil, e.Denied
	}
	host := b.Account + ".r2.cloudflarestorage.com"
	path := "/" + b.Name + "/office-private-v1/" + key + ".age"
	verb, credential, headers, names := "GET", "ARCHIVE_READ", "host:"+host+"\n", "host"
	if body != nil {
		verb, credential = "PUT", "ARCHIVE_WRITE"
		headers = "content-type:application/octet-stream\n" + headers + "if-none-match:*\n"
		names = "content-type;host;if-none-match"
	}
	id, secret := r.get(credential+"_ID"), r.get(credential+"_SECRET")
	if !e.ID(id) || secret == "" || r.get("ARCHIVE_READ_ID") == r.get("ARCHIVE_WRITE_ID") {
		return nil, e.Denied
	}
	req, err := http.NewRequestWithContext(ctx, verb, "https://"+host+path, bytes.NewReader(body))
	if err != nil {
		return nil, e.Denied
	}
	stamp := now.UTC().Format("20060102T150405Z")
	scope := stamp[:8] + "/auto/s3/aws4_request"
	hash := e.SHA(body)
	names += ";x-amz-content-sha256;x-amz-date"
	canonical := verb + "\n" + path + "\n\n" + headers + "x-amz-content-sha256:" + hash + "\nx-amz-date:" + stamp + "\n\n" + names + "\n" + hash
	signing := []byte("AWS4" + secret)
	for _, s := range []string{stamp[:8], "auto", "s3", "aws4_request", "AWS4-HMAC-SHA256\n" + stamp + "\n" + scope + "\n" + e.SHA([]byte(canonical))} {
		mac := hmac.New(sha256.New, signing)
		mac.Write([]byte(s))
		clear(signing)
		signing = mac.Sum(nil)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("If-None-Match", "*")
	}
	req.Header.Set("X-Amz-Content-Sha256", hash)
	req.Header.Set("X-Amz-Date", stamp)
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+id+"/"+scope+",SignedHeaders="+names+",Signature="+hex.EncodeToString(signing))
	return req, nil
}

func (r records) archive(j e.Job) (any, error) {
	var b bucket
	if e.Decode(j.Routes["archive"], &b) != nil || !e.Digest(j.ID) {
		return nil, e.Denied
	}
	keys, names, err := private.ParseRecipients(b.Recipient)
	if err != nil || len(keys) != 1 || names[0] != b.Recipient {
		return nil, e.Denied
	}
	var q struct {
		Digest string
		Head   string
		Record json.RawMessage
	}
	if e.Decode(j.Body, &q) != nil || !e.Digest(q.Head) || !e.Digest(q.Digest) {
		return nil, e.Denied
	}
	key := e.SHA([]byte(j.Company + "/" + q.Head + "/" + q.Digest))
	if j.ID != key {
		return nil, e.Denied
	}
	read := func() ([]byte, error) {
		req, err := r.r2(j.Context, b, key, nil, j.Clock())
		if err != nil {
			return nil, err
		}
		return r.fetch(req, 12<<20)
	}
	if j.Op == "recover" {
		return j.Do("9.7", "recover", "", 0, []string{"custodian", "delivery"}, func(id string) (any, error) {
			data, err := read()
			if err != nil || !bytes.HasPrefix(data, []byte("-----BEGIN AGE ENCRYPTED FILE-----")) || j.Current(id) != nil {
				return nil, e.Uncertain
			}
			return object{"ciphertext": string(data), "sha256": e.SHA(data)}, nil
		})
	}
	data, err := jcs.Canonicalize(q.Record)
	if err != nil || e.SHA(data) != q.Digest {
		return nil, e.Denied
	}
	return j.Do("9.7", "archive", "", 0, []string{"custodian", "records"}, func(id string) (any, error) {
		sealed, err := private.Seal(object{"schema": "office.archive/v1", "company": j.Company, "head": q.Head, "record": q.Record, "digest": q.Digest}, keys)
		if err != nil {
			return nil, e.Denied
		}
		req, err := r.r2(j.Context, b, key, sealed, j.Clock())
		if err != nil || j.Current(id) != nil {
			return nil, e.Denied
		}
		if _, err = r.fetch(req, 4096); err != nil {
			return nil, e.Uncertain
		}
		observed, err := read()
		if err != nil || !bytes.Equal(observed, sealed) {
			return nil, e.Uncertain
		}
		return object{"object": key, "sha256": e.SHA(sealed)}, nil
	})
}
