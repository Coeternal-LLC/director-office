package workspace

import (
	"bytes"
	"encoding/base64"
	"mime/multipart"
	"net/http"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/action"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

type resource struct {
	Token    string `json:"token_id"`
	Exposure string `json:"exposure_sha256"`
	Zone     string `json:"zone"`
	Domain   string `json:"domain"`
	Project  string `json:"project"`
	Resource string `json:"resource_id,omitempty"`
	Consumer string `json:"consumer_id,omitempty"`
	Key      string `json:"key,omitempty"`
	Value    string `json:"value,omitempty"`
}

func (x resource) host() string { return x.Project + "." + x.Domain }
func resourcePlan(j job, p action.Plan) (action.Plan, execute, error) {
	var x resource
	if parse(j.Args, &x) != nil || !opaque.MatchString(x.Token) || !opaque.MatchString(x.Zone) || !digest.MatchString(x.Exposure) || !host(x.Domain) || !label.MatchString(x.Project) || !host(x.host()) || x.Resource != "" && !opaque.MatchString(x.Resource) || x.Consumer != "" && !opaque.MatchString(x.Consumer) || len(x.Value) > 128<<10 {
		return p, nil, invalid
	}
	valid := false
	switch j.Operation {
	case "create-d1", "create-kv", "create-queue", "create-bucket", "create-widget", "certificate", "traffic":
		valid = x.Resource == "" && x.Key == "" && x.Value == ""
	case "purge":
		valid = publicPath(x.Value)
	case "dns-publish", "dns-withdraw":
		valid = digest.MatchString(x.Value) && (j.Operation == "dns-withdraw") == (x.Resource != "")
	case "kv-put", "d1-put", "object-put":
		valid = opaque.MatchString(x.Key) && x.Value != "" && x.Resource != ""
	case "image":
		valid = x.Value != ""
	case "attach-pull":
		valid = x.Resource != "" && x.Consumer == ""
	case "detach-pull":
		valid = x.Resource != "" && x.Consumer != ""
	case "enqueue":
		valid = x.Resource != "" && x.Value != ""
	case "consume":
		valid = x.Resource != "" && x.Consumer != "" && digest.MatchString(x.Value)
	}
	if !valid {
		return p, nil, invalid
	}
	p.Capability = "4.3"
	switch j.Operation {
	case "enqueue", "consume":
		p.Key = fingerprint([]string{j.Operation, j.Account, x.Resource, hash(x.Value)})
	case "attach-pull", "detach-pull":
		p.Key = fingerprint([]string{j.Operation, j.Account, x.Resource, x.Consumer})
	case "kv-put", "object-put", "d1-put":
		p.Key = fingerprint([]string{j.Operation, j.Account, x.Resource, x.Key, hash(x.Value)})
	case "dns-publish", "dns-withdraw", "purge", "image":
		p.Key = fingerprint([]string{j.Operation, j.Account, x.host(), hash(x.Value)})
	}
	if strings.HasPrefix(j.Operation, "create-") {
		p.Key = fingerprint([]string{j.Account, j.Operation, x.Project})
	}
	return p, func(s *session) (any, error) {
		if !s.verified(x.Token) || !s.zone(x.Zone, x.Domain) {
			return nil, uncertain
		}
		return s.resource(x)
	}, nil
}
func (s *session) resource(x resource) (any, error) {
	title := "spirit-" + x.Project
	root, zone := s.account()+"/", "zones/"+x.Zone+"/"
	if strings.HasPrefix(s.Operation, "create-") {
		table := map[string][3]string{"create-d1": {"d1/database", "name", "uuid"}, "create-kv": {"storage/kv/namespaces", "title", "id"}, "create-queue": {"queues", "queue_name", "queue_id"}, "create-bucket": {"r2/buckets", "name", "name"}, "create-widget": {"challenges/widgets", "name", "sitekey"}}
		t := table[s.Operation]
		data := object{t[1]: title}
		if s.Operation == "create-widget" {
			data["mode"] = "managed"
			data["domains"] = []string{x.host()}
		}
		if s.Operation == "create-bucket" {
			v, e := s.cf("GET", root+t[0]+"?name_contains="+title, nil)
			if e != nil || fingerprint(obj(v)["buckets"]) != fingerprint([]any{}) {
				return nil, uncertain
			}
		}
		r, e := s.cf("POST", root+t[0], data)
		if e != nil || obj(r)[t[1]] != title || !opaque.MatchString(str(obj(r)[t[2]])) || s.Operation == "create-widget" && fingerprint(obj(r)["domains"]) != fingerprint(data["domains"]) {
			return nil, uncertain
		}
		return object{"resource_id": obj(r)[t[2]], "name": title}, nil
	}
	var result any
	var err error
	switch s.Operation {
	case "traffic":
		return s.traffic(x)
	case "certificate":
		r, e := s.cf("GET", zone+"ssl/certificate_packs?status=all", nil)
		if e == nil {
			for _, item := range array(r) {
				for _, h := range array(obj(item)["hosts"]) {
					if (h == x.host() || h == "*."+x.Domain) && obj(item)["status"] == "active" {
						return object{"active_pack_sha256": fingerprint(item)}, nil
					}
				}
			}
		}
		return nil, uncertain
	case "dns-publish", "dns-withdraw":
		return s.proofRecord(x, zone+"dns_records")
	case "purge":
		result, err = s.cf("POST", zone+"purge_cache", object{"files": []string{"https://" + x.host() + x.Value}})
		if obj(result)["id"] != x.Zone {
			return nil, uncertain
		}
	case "image":
		png, e := base64.StdEncoding.DecodeString(x.Value)
		if e != nil || !bytes.HasPrefix(png, []byte("\x89PNG\r\n\x1a\n")) {
			return nil, invalid
		}
		var b bytes.Buffer
		m := multipart.NewWriter(&b)
		f, e := m.CreateFormFile("file", "public.png")
		if e != nil {
			return nil, invalid
		}
		f.Write(png)
		m.WriteField("metadata", string(args(object{"project": x.Project, "request": s.id})))
		m.WriteField("requireSignedURLs", "true")
		m.Close()
		raw, e := s.request("POST", cfAPI+root+"images/v1", s.secret, m.FormDataContentType(), b.Bytes())
		v, err := jcs.Decode(raw)
		r := obj(obj(v)["result"])
		if e != nil || err != nil || obj(v)["success"] != true || r["requireSignedURLs"] != true || !opaque.MatchString(str(r["id"])) {
			return nil, uncertain
		}
		return object{"image": r["id"]}, nil
	case "d1-put", "object-put", "kv-put":
		target := map[string][2]string{"d1-put": {"d1/database/", "name"}, "kv-put": {"storage/kv/namespaces/", "title"}, "object-put": {"r2/buckets/", "name"}}[s.Operation]
		path := root + target[0] + x.Resource
		v, e := s.cf("GET", path, nil)
		if e != nil || obj(v)[target[1]] != title {
			return nil, uncertain
		}
		if s.Operation == "d1-put" {
			if obj(v)["uuid"] != x.Resource {
				return nil, uncertain
			}
			result, err = s.cf("POST", path+"/query", object{"batch": []object{{"sql": "CREATE TABLE IF NOT EXISTS public_entries (key TEXT PRIMARY KEY, value TEXT NOT NULL)"}, {"sql": "INSERT INTO public_entries(key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", "params": []string{x.Key, x.Value}}}})
			if len(array(result)) != 2 || obj(array(result)[0])["success"] != true || obj(array(result)[1])["success"] != true {
				return nil, uncertain
			}
		} else {
			data := []byte(x.Value)
			if s.Operation == "kv-put" {
				if obj(v)["id"] != x.Resource {
					return nil, uncertain
				}
				path += "/values/" + x.Key
			} else {
				if x.Resource != title {
					return nil, uncertain
				}
				path += "/objects/" + x.Key
				data, e = base64.StdEncoding.DecodeString(x.Value)
				if e != nil || len(data) == 0 {
					return nil, invalid
				}
			}
			raw, e := s.request("PUT", cfAPI+path, s.secret, "application/octet-stream", data)
			result, err = jcs.Decode(raw)
			if e != nil || obj(result)["success"] != true {
				return nil, uncertain
			}
		}
	default:
		return s.queue(x, root+"queues/"+x.Resource, title)
	}
	if err != nil {
		return nil, uncertain
	}
	return object{"id": s.id, "ack_sha256": fingerprint(result)}, nil
}
func (s *session) proofRecord(x resource, path string) (any, error) {
	name := "_spirit-site." + x.host()
	content := "\"spirit-module-sha256=" + x.Value + "\""
	match := func(r object) bool {
		return r["type"] == "TXT" && r["name"] == name && r["content"] == content && opaque.MatchString(str(r["id"]))
	}
	v, e := s.cf("GET", path+"?name="+name, nil)
	rows := array(v)
	if e != nil || rows == nil {
		return nil, uncertain
	}
	if s.Operation == "dns-publish" {
		if len(rows) != 0 {
			return nil, uncertain
		}
		r, e := s.cf("POST", path, object{"type": "TXT", "name": name, "content": content, "ttl": 300})
		if e != nil || !match(obj(r)) {
			return nil, uncertain
		}
		return object{"record_id": obj(r)["id"]}, nil
	}
	if len(rows) != 1 || obj(rows[0])["id"] != x.Resource || !match(obj(rows[0])) {
		return nil, uncertain
	}
	r, e := s.cf("DELETE", path+"/"+x.Resource, nil)
	if e != nil || obj(r)["id"] != x.Resource {
		return nil, uncertain
	}
	return object{"removed": x.Resource}, nil
}
func (s *session) queue(x resource, path, title string) (any, error) {
	r, e := s.cf("GET", path, nil)
	q := obj(r)
	cons := array(q["consumers"])
	if e != nil || q["queue_name"] != title || q["queue_id"] != x.Resource || cons == nil || q["consumers_total_count"] != float64(len(cons)) {
		return nil, uncertain
	}
	if x.Consumer == "" {
		if len(cons) != 0 {
			return nil, uncertain
		}
	} else {
		if len(cons) != 1 {
			return nil, uncertain
		}
		c := obj(cons[0])
		if c["consumer_id"] != x.Consumer || c["type"] != "http_pull" || c["script"] != nil || c["service"] != nil || c["dead_letter_queue"] != nil {
			return nil, uncertain
		}
	}
	switch s.Operation {
	case "attach-pull":
		v, e := s.cf("POST", path+"/consumers", object{"type": "http_pull"})
		if e != nil || obj(v)["type"] != "http_pull" || !opaque.MatchString(str(obj(v)["consumer_id"])) {
			return nil, uncertain
		}
		return object{"consumer": obj(v)["consumer_id"]}, nil
	case "detach-pull":
		_, e := s.cf("DELETE", path+"/consumers/"+x.Consumer, nil)
		return object{"consumer": x.Consumer}, e
	case "enqueue":
		payload := string(args(object{"origin": s.id, "message": x.Value}))
		_, e := s.cf("POST", path+"/messages", object{"content_type": "text", "body": payload})
		return object{"message_sha256": hash(payload), "origin": s.id}, e
	}
	// Only an exact previously reviewed enqueue digest is acknowledged. The
	// durable reservation already names that delivery before releasing its lease.
	v, e := s.cf("POST", path+"/messages/pull", object{"batch_size": 1, "visibility_timeout_ms": 60000})
	rows := array(obj(v)["messages"])
	if e != nil || len(rows) != 1 {
		return nil, uncertain
	}
	row := obj(rows[0])
	raw := str(row["body"])
	if !strings.HasPrefix(raw, "{") {
		b, e := base64.StdEncoding.DecodeString(raw)
		if e != nil {
			return nil, uncertain
		}
		raw = string(b)
	}
	if hash(raw) != x.Value || !opaque.MatchString(str(row["id"])) || str(row["lease_id"]) == "" {
		return nil, uncertain
	}
	v, e = s.cf("POST", path+"/messages/ack", object{"acks": []object{{"lease_id": row["lease_id"]}}, "retries": []any{}})
	if e != nil || obj(v)["ackCount"] != float64(1) || obj(v)["retryCount"] != float64(0) || len(obj(obj(v)["warnings"])) != 0 {
		return nil, uncertain
	}
	return object{"message_sha256": x.Value, "message_id": row["id"], "acked": true}, nil
}
func (s *session) traffic(x resource) (any, error) {
	const query = `query Traffic($zoneTag:string!,$host:string!,$from:Time!,$to:Time!){
 viewer{zones(filter:{zoneTag:$zoneTag}){zoneTag httpRequestsAdaptive(limit:100,orderBy:[datetime_DESC],filter:{clientRequestHTTPHost:$host,datetime_geq:$from,datetime_leq:$to}){clientRequestHTTPHost edgeResponseStatus}}}}`
	end := time.Now().UTC()
	v, e := s.json(http.MethodPost, cfAPI+"graphql", s.secret, object{"query": query, "variables": object{"zoneTag": x.Zone, "host": x.host(), "from": end.Add(-time.Hour).Format(time.RFC3339), "to": end.Format(time.RFC3339)}})
	zones := array(obj(obj(v["data"])["viewer"])["zones"])
	if e != nil || v["errors"] != nil || len(zones) != 1 || obj(zones[0])["zoneTag"] != x.Zone {
		return nil, uncertain
	}
	rows := array(obj(zones[0])["httpRequestsAdaptive"])
	if rows == nil || len(rows) > 100 {
		return nil, uncertain
	}
	errors := 0
	for _, row := range rows {
		code, _ := obj(row)["edgeResponseStatus"].(float64)
		if obj(row)["clientRequestHTTPHost"] != x.host() || code < 100 || code > 599 {
			return nil, uncertain
		}
		if code >= 400 {
			errors++
		}
	}
	return object{"sample": len(rows), "errors": errors, "sample_sha256": fingerprint(rows)}, nil
}
