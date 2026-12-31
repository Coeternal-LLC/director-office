package records

import (
	"encoding/base64"
	"strconv"
	"strings"
	"time"

	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
)

// The manager's installation cannot invoke this path. The separately
// commissioned release worker can advance only the ship workflow's one-line
// image change. It never uploads code or edits the deployment recipe.
const releaseRepo = "Coeternal-LLC/director-office"
const compose = "deploy/docker-compose.yml"
const shipToken = "RELEASE_INSTALLATION_TOKEN"

type pin struct {
	Base, Commit, Image, Previous, Before, After string
	Pull, Build                                  int
}
type pull struct {
	Number                 int
	State, Mergeable_state string
	Draft, Merged          bool
	Mergeable              *bool
	Base, Head             struct {
		Ref, SHA string
		Repo     struct {
			FullName string `json:"full_name"`
		}
	}
}

func (r records) release(j e.Job) (any, error) {
	var p pin
	var policy struct {
		Until      time.Time
		Repository int64
		Credential string
	}
	token := r.get(shipToken)
	if j.Company != "creator" || e.Decode(j.Routes["release"], &policy) != nil || e.Decode(j.Body, &p) != nil ||
		policy.Repository < 1 || policy.Credential != e.SHA([]byte(token)) || token == "" || token == r.get(installation) ||
		!j.Clock().Before(policy.Until) || policy.Until.Sub(j.Clock()) > time.Hour || !blob.MatchString(p.Base) || !blob.MatchString(p.Commit) ||
		!e.Digest(p.Image) || !e.Digest(p.Previous) || !e.Digest(p.Before) || !e.Digest(p.After) || j.ID != p.Commit || p.Image == p.Previous ||
		p.Build < 1 || p.Pull < 0 || (j.Op == "release_open") != (p.Pull == 0) {
		return nil, e.Denied
	}
	root := github + "/repos/" + releaseRepo
	branch := "ship/pin-" + p.Image[:12]
	call := func(method, path string, body, out any) error {
		return r.api(j.Context, method, root+path, shipToken, "", body, out)
	}
	check := func() bool {
		var build struct {
			HeadSHA                  string `json:"head_sha"`
			HeadBranch               string `json:"head_branch"`
			Path, Conclusion, Status string
			Repository               struct{ ID int64 }
		}
		if call("GET", "/actions/runs/"+strconv.Itoa(p.Build), nil, &build) != nil || build.HeadSHA != p.Base || build.HeadBranch != "main" || build.Repository.ID != policy.Repository || build.Path != ".github/workflows/ship.yml" || build.Conclusion != "success" || build.Status != "completed" {
			return false
		}
		var base struct{ Object struct{ SHA string } }
		if call("GET", "/git/ref/heads/main", nil, &base) != nil || base.Object.SHA != p.Base {
			return false
		}
		var commit struct {
			SHA     string
			Parents []struct{ SHA string }
			Files   []struct {
				Filename, Status     string
				Additions, Deletions int
			}
		}
		if call("GET", "/commits/"+branch, nil, &commit) != nil || commit.SHA != p.Commit || len(commit.Parents) != 1 || commit.Parents[0].SHA != p.Base || len(commit.Files) != 1 {
			return false
		}
		f := commit.Files[0]
		if f.Filename != compose || f.Status != "modified" || f.Additions != 1 || f.Deletions != 1 {
			return false
		}
		var file struct{ Encoding, Content string }
		if call("GET", "/contents/"+compose+"?ref="+p.Base, nil, &file) != nil || file.Encoding != "base64" {
			return false
		}
		b, err := base64.StdEncoding.DecodeString(file.Content)
		const image = "ghcr.io/coeternal-llc/director-office@sha256:"
		if err != nil || e.SHA(b) != p.Before || strings.Count(string(b), image+p.Previous) != 1 {
			return false
		}
		expected := strings.Replace(string(b), image+p.Previous, image+p.Image, 1)
		if e.SHA([]byte(expected)) != p.After || call("GET", "/contents/"+compose+"?ref="+p.Commit, nil, &file) != nil || file.Encoding != "base64" {
			return false
		}
		after, err := base64.StdEncoding.DecodeString(file.Content)
		return err == nil && string(after) == expected
	}
	if !check() {
		return nil, e.Denied
	}
	matched := func(v pull) bool {
		return v.State == "open" && !v.Merged && !v.Draft && v.Number > 0 && v.Base.Ref == "main" && v.Base.SHA == p.Base && v.Head.Ref == branch && v.Head.SHA == p.Commit && v.Head.Repo.FullName == releaseRepo && v.Base.Repo.FullName == releaseRepo
	}
	return j.Do("9.2", j.Op, "", 0, []string{"creator", "verifier", "handoff"}, func(id string) (any, error) {
		if !check() {
			return nil, e.Denied
		}
		if j.Op == "release_open" {
			var pr pull
			body := object{"base": "main", "head": branch, "title": "Pin the reviewed Office image " + p.Image[:12], "body": "Reviewed ship commit " + p.Commit + " and build " + strconv.Itoa(p.Build) + "."}
			if j.Current(id) != nil || !j.Clock().Before(policy.Until) || call("POST", "/pulls", body, &pr) != nil || !matched(pr) {
				return nil, e.Uncertain
			}
			return object{"number": pr.Number, "commit": p.Commit}, nil
		}
		path := "/pulls/" + strconv.Itoa(p.Pull)
		var pr pull
		if j.Op != "release_merge" || call("GET", path, nil, &pr) != nil || !matched(pr) || pr.Number != p.Pull || pr.Mergeable == nil || !*pr.Mergeable || pr.Mergeable_state != "clean" {
			return nil, e.Denied
		}
		var result struct {
			Merged bool
			SHA    string
		}
		if j.Current(id) != nil || !j.Clock().Before(policy.Until) || call("PUT", path+"/merge", object{"sha": p.Commit, "merge_method": "merge"}, &result) != nil || !result.Merged || !blob.MatchString(result.SHA) {
			return nil, e.Uncertain
		}
		return object{"merged": result.SHA, "deployment_verified": false}, nil
	})
}
