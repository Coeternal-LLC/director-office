package records

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
)

// This installation is deliberately useless for releasing the Office.
// Verify its only visible repository, including immutable node and numeric IDs.
const github = "https://api.github.com"
const installation = "WORK_INSTALLATION_TOKEN"

type repo struct {
	Owner, Name, Node            string
	Number                       int64
	Until                        time.Time
	Board, StatusField, Category string
	Statuses                     []string
}

var blob = regexp.MustCompile("^[0-9a-f]{40}$")

func (r records) access(j e.Job, p repo) bool {
	if !e.ID(p.Owner) || !e.ID(p.Name) || !e.ID(p.Node) || p.Number < 1 || p.Number > e.Max || !j.Clock().Before(p.Until) || p.Until.Sub(j.Clock()) > time.Hour ||
		strings.EqualFold(p.Name, "director-office") || strings.EqualFold(p.Name, "company-log") {
		return false
	}
	var list struct {
		Total int `json:"total_count"`
		Repos []struct {
			ID                          int64
			Name                        string `json:"full_name"`
			Node                        string `json:"node_id"`
			Private, Archived, Disabled *bool
		} `json:"repositories"`
	}
	if r.api(j.Context, "GET", github+"/installation/repositories?per_page=2", installation, "", nil, &list) != nil || list.Total != 1 || len(list.Repos) != 1 {
		return false
	}
	only := list.Repos[0]
	no := func(b *bool) bool { return b != nil && !*b }
	return only.ID == p.Number && only.Name == p.Owner+"/"+p.Name && only.Node == p.Node && no(only.Private) && no(only.Archived) && no(only.Disabled)
}

type work struct {
	Number    int    `json:"number,omitempty"`
	Name      string `json:"name,omitempty"`
	Previous  string `json:"previous,omitempty"`
	Title     string `json:"title,omitempty"`
	Text      string `json:"text,omitempty"`
	Item      string `json:"item,omitempty"`
	Selection string `json:"selection,omitempty"`
	Thread    string `json:"thread,omitempty"`
	Source    string `json:"source,omitempty"`
}

func (r records) work(j e.Job) (any, error) {
	var p repo
	var q work
	if e.Decode(j.Routes["github"], &p) != nil || e.Decode(j.Body, &q) != nil || !r.access(j, p) {
		return nil, e.Denied
	}
	path := github + "/repos/" + p.Owner + "/" + p.Name
	get := func(url string, out any) error { return r.api(j.Context, "GET", url, installation, "", nil, out) }
	issue := path + "/issues/" + strconv.Itoa(q.Number)
	doc := path + "/contents/office-docs/" + q.Name + ".md"
	if q.Name != "" && !e.ID(q.Name) || q.Number < 0 || q.Number > 1<<31-1 {
		return nil, e.Denied
	}
	readIssue := func() (object, error) {
		var v object
		if q.Number == 0 || get(issue, &v) != nil || v["number"] != float64(q.Number) || v["pull_request"] != nil || v["repository_url"] != path {
			return nil, e.Uncertain
		}
		return v, nil
	}
	switch j.Op {
	case "issue":
		return readIssue()
	case "issues":
		var v []object
		if q.Number == 0 || get(path+"/issues?per_page=50&state=all&page="+strconv.Itoa(q.Number), &v) != nil || len(v) > 50 {
			return nil, e.Uncertain
		}
		out := []object{}
		for _, row := range v {
			if row["repository_url"] != path {
				return nil, e.Uncertain
			}
			if row["pull_request"] == nil {
				out = append(out, row)
			}
		}
		return out, nil
	case "document":
		var v struct{ SHA, Content, Path, Type, Encoding string }
		if q.Name == "" || get(doc+"?ref=office-work", &v) != nil || v.Type != "file" || v.Path != "office-docs/"+q.Name+".md" || !blob.MatchString(v.SHA) || v.Encoding != "base64" {
			return nil, e.Uncertain
		}
		b, err := base64.StdEncoding.DecodeString(v.Content)
		if err != nil || !utf8.Valid(b) || len(b) > 65536 {
			return nil, e.Uncertain
		}
		return object{"sha": v.SHA, "text": string(b)}, nil
	case "post", "answer", "report", "thread", "status", "item":
		return r.graph(j, p, q)
	}
	if strings.TrimSpace(q.Text) == "" || len(q.Text) > 60000 || strings.ContainsAny(q.Text, "\x00\r") || len(q.Title) > 180 || strings.ContainsAny(q.Title, "\r\n") {
		return nil, e.Denied
	}
	var cap, verb, url string
	var body object
	switch j.Op {
	case "write_document":
		if q.Name == "" || q.Previous != "" && !blob.MatchString(q.Previous) {
			return nil, e.Denied
		}
		cap, verb, url = "9.4", "PUT", doc
		body = object{"branch": "office-work", "message": "Update " + q.Name, "content": base64.StdEncoding.EncodeToString([]byte(q.Text))}
		if q.Previous != "" {
			body["sha"] = q.Previous
		}
	case "new_issue", "edit_issue":
		if strings.TrimSpace(q.Title) == "" {
			return nil, e.Denied
		}
		cap, verb, url = "9.3", "POST", path+"/issues"
		if j.Op == "edit_issue" {
			if q.Number == 0 || q.Previous == "" {
				return nil, e.Denied
			}
			verb, url = "PATCH", issue
		}
		body = object{"title": q.Title, "body": q.Text}
	default:
		return nil, e.Denied
	}
	return j.Do(cap, j.Op, "", 0, []string{"project", "disclosure"}, func(id string) (any, error) {
		if !r.access(j, p) {
			return nil, e.Denied
		}
		if j.Op == "edit_issue" {
			v, err := readIssue()
			if err != nil || v["updated_at"] != q.Previous {
				return nil, e.Denied
			}
		}
		var v object
		if j.Current(id) != nil || !j.Clock().Before(p.Until) || r.api(j.Context, verb, url, installation, "", body, &v) != nil {
			return nil, e.Uncertain
		}
		if cap == "9.4" {
			file, _ := v["content"].(map[string]any)
			hash, _ := file["sha"].(string)
			if !blob.MatchString(hash) || file["path"] != "office-docs/"+q.Name+".md" {
				return nil, e.Uncertain
			}
			return object{"sha": hash}, nil
		}
		if v["repository_url"] != path || v["number"] == nil || v["title"] != q.Title || v["body"] != q.Text || v["pull_request"] != nil || verb == "PATCH" && v["number"] != float64(q.Number) {
			return nil, e.Uncertain
		}
		return object{"number": v["number"], "updated_at": v["updated_at"]}, nil
	})
}

func (r records) graph(j e.Job, p repo, q work) (any, error) {
	call := func(query string, vars object) (object, error) {
		var v struct {
			Data   object
			Errors []json.RawMessage
		}
		if r.api(j.Context, "POST", github+"/graphql", installation, "", object{"query": query, "variables": vars}, &v) != nil || len(v.Errors) > 0 || v.Data == nil {
			return nil, e.Uncertain
		}
		return v.Data, nil
	}
	var mutation, key, cap string
	var vars object
	value := func(v any, k string) any { o, _ := v.(map[string]any); return o[k] }
	read := func() (any, error) {
		var query, id string
		tasks := j.Op == "item" || j.Op == "status"
		if tasks {
			id = q.Item
			query = "query($id:ID!){node(id:$id){... on ProjectV2Item{id project{id} content{... on Issue{number repository{id}}} fieldValues(first:50){nodes{... on ProjectV2ItemFieldSingleSelectValue{optionId field{... on ProjectV2SingleSelectField{id}}}}}}}}"
		} else {
			id = q.Thread
			query = "query($id:ID!){node(id:$id){... on Discussion{id repository{id} category{id} title body comments(first:25){nodes{id body}}}}}"
		}
		if !e.ID(id) {
			return nil, e.Denied
		}
		data, err := call(query, object{"id": id})
		node := data["node"]
		if err != nil || value(node, "id") != id {
			return nil, e.Uncertain
		}
		if tasks {
			content := value(node, "content")
			if value(value(node, "project"), "id") != p.Board || value(value(content, "repository"), "id") != p.Node || value(content, "number") != float64(q.Number) {
				return nil, e.Denied
			}
		} else if value(value(node, "repository"), "id") != p.Node || value(value(node, "category"), "id") != p.Category {
			return nil, e.Denied
		}
		return node, nil
	}
	switch j.Op {
	case "thread", "item":
		return read()
	case "status":
		if !slices.Contains(p.Statuses, q.Selection) || !e.ID(p.Board) || !e.ID(p.StatusField) || !e.ID(q.Selection) {
			return nil, e.Denied
		}
		cap, key = "9.3", "updateProjectV2ItemFieldValue"
		mutation = "mutation($in:UpdateProjectV2ItemFieldValueInput!){updateProjectV2ItemFieldValue(input:$in){projectV2Item{id}}}"
		vars = object{"projectId": p.Board, "itemId": q.Item, "fieldId": p.StatusField, "value": object{"singleSelectOptionId": q.Selection}}
	case "report", "post", "answer":
		if j.Company != "spirit" || !e.ID(p.Category) || !e.Digest(q.Source) || len(q.Text) > 12000 || strings.TrimSpace(q.Text) == "" {
			return nil, e.Denied
		}
		cap = "5.8"
		if j.Op == "report" {
			cap = "5.7"
		}
		if j.Op == "answer" {
			key = "addDiscussionComment"
			mutation = "mutation($in:AddDiscussionCommentInput!){addDiscussionComment(input:$in){comment{id body discussion{id}}}}"
			vars = object{"discussionId": q.Thread, "body": q.Text}
		} else {
			if len(q.Title) > 180 || strings.TrimSpace(q.Title) == "" {
				return nil, e.Denied
			}
			key = "createDiscussion"
			mutation = "mutation($in:CreateDiscussionInput!){createDiscussion(input:$in){discussion{id title body repository{id} category{id}}}}"
			vars = object{"repositoryId": p.Node, "categoryId": p.Category, "title": q.Title, "body": q.Text}
		}
	default:
		return nil, e.Denied
	}
	return j.Do(cap, j.Op, "", 0, []string{"project", "disclosure"}, func(id string) (any, error) {
		if !r.access(j, p) {
			return nil, e.Denied
		}
		if j.Op == "status" || j.Op == "answer" {
			if _, err := read(); err != nil {
				return nil, err
			}
		}
		if j.Current(id) != nil || !j.Clock().Before(p.Until) {
			return nil, e.Denied
		}
		data, err := call(mutation, object{"in": vars})
		if err != nil {
			return nil, err
		}
		v := data[key]
		switch j.Op {
		case "status":
			if value(value(v, "projectV2Item"), "id") != q.Item {
				return nil, e.Uncertain
			}
			observed, err := read()
			if err != nil {
				return nil, e.Uncertain
			}
			nodes, _ := value(value(observed, "fieldValues"), "nodes").([]any)
			for _, f := range nodes {
				if value(value(f, "field"), "id") == p.StatusField && value(f, "optionId") == q.Selection {
					return observed, nil
				}
			}
			return nil, e.Uncertain
		case "answer":
			c := value(v, "comment")
			if value(c, "body") != q.Text || value(value(c, "discussion"), "id") != q.Thread || value(c, "id") == nil {
				return nil, e.Uncertain
			}
		default:
			d := value(v, "discussion")
			if value(d, "body") != q.Text || value(d, "title") != q.Title || value(value(d, "category"), "id") != p.Category || value(value(d, "repository"), "id") != p.Node || value(d, "id") == nil {
				return nil, e.Uncertain
			}
		}
		return v, nil
	})
}
