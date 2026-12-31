package recordopcmd

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func gitRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init", "-q")
	os.WriteFile(filepath.Join(dir, "policy.lean"), []byte("policy text\n"), 0o644)
	run("add", "policy.lean")
	run("commit", "-q", "-m", "policy")
	return dir
}

func TestSourceEvidence(t *testing.T) {
	repo := gitRepo(t)
	src, err := sourceEvidence(repo, "policy.lean")
	if err != nil {
		t.Fatal(err)
	}
	got := src["sha256"].(map[string]any)["policy.lean"].(string)
	if len(got) != 64 || src["commit"] == "" {
		t.Fatalf("bad evidence %v", src)
	}
	if _, err := sourceEvidence(repo, "missing.lean"); err == nil {
		t.Fatal("hashed an uncommitted path")
	}
	os.WriteFile(filepath.Join(repo, "policy.lean"), []byte("edited\n"), 0o644)
	if _, err := sourceEvidence(repo, "policy.lean"); err == nil {
		t.Fatal("signed a dirty worktree")
	}
}
