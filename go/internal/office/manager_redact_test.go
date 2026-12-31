package office

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/private"
	"github.com/Coeternal-LLC/director-office/go/internal/tools"
)

// shell is a toolset that prints an email address, as git log does.
type shell struct{ ran string }

func (s *shell) Name() string   { return "shell" }
func (s *shell) System() string { return "test shell" }
func (s *shell) Host() string   { return "localhost" }
func (s *shell) Notes() string  { return "" }
func (s *shell) Specs() []tools.Spec {
	return []tools.Spec{{Name: "run_command", Operation: "run", Params: map[string]any{"command": tools.String("c")}}}
}
func (s *shell) Run(c tools.Call) (tools.Result, error) {
	s.ran = tools.Str(c.Args, "command")
	return tools.Result{Output: map[string]any{"stdout": "Author: Ada <ada@example.com>\n\n@app.route('/')\n"}}, nil
}

func TestManagerOutputCannotStopTheMirror(t *testing.T) {
	const cmd = `git config user.email bob@example.com && git log`
	args, _ := json.Marshal(map[string]any{"command": cmd})
	o, _, seen := newManagerOffice(t, []map[string]any{
		{"role": "assistant", "content": "Asking ada@example.com.", "tool_calls": []any{toolCall("c1", "run_command", string(args))}},
		{"role": "assistant", "content": "The author is ada@example.com."},
	})
	sh := &shell{}
	o.Manager.Toolsets = []tools.Toolset{sh}
	permitAll(t, o)
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	o.Private = &PrivateFiles{Dir: t.TempDir(), Recipients: []age.Recipient{id.Recipient()}}
	_, res, err := o.ManagerTask("rachel", "Who wrote this?", map[string]any{})
	if err != nil || res["outcome"] != "success" {
		t.Fatal(err, res["outcome"])
	}
	if sh.ran != cmd {
		t.Fatalf("the command that ran was changed: %q", sh.ran)
	}
	if b, _ := json.Marshal((*seen)[1]["messages"]); !strings.Contains(string(b), "ada@example.com") {
		t.Fatal("the manager did not see its own output")
	}
	b, _ := json.Marshal(o.Store.All())
	if strings.Contains(string(b), "ada@example.com") || strings.Contains(string(b), "bob@example.com") {
		t.Fatal("an address reached the log")
	}
	if !strings.Contains(string(b), "@app.route") || !strings.Contains(string(b), "git config user.email") {
		t.Fatal("more than the address was redacted")
	}
	if p := entry.VerifyChain(o.Store.All(), false); len(p) > 0 {
		t.Fatal(p)
	}
	published(t, o)

	// The originals are in the private files.
	var originals string
	for _, e := range o.Store.All() {
		seq, _ := entry.Int(e["seq"])
		ct, err := os.ReadFile(o.Private.Path(seq))
		if os.IsNotExist(err) {
			continue
		}
		file, err := private.Open(ct, id)
		if err != nil {
			t.Fatal(err)
		}
		if p := private.Check(file, e); len(p) > 0 {
			t.Fatal(p)
		}
		b, _ := json.Marshal(file)
		originals += string(b)
	}
	if !strings.Contains(originals, "ada@example.com") || !strings.Contains(originals, "bob@example.com") {
		t.Fatal("the originals were lost")
	}
}
