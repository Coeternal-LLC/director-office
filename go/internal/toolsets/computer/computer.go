// Package computer gives the manager a Linux shell: the manager-computer Worker in Coeternal Core
// (ops/manager-computer), a Cloudflare Sandbox the office drives. The manager never reaches the
// sandbox directly; every command passes through here, so the office logs it before it runs and
// logs its full report after.
//
// Settings: COMPUTER_URL (the Worker's address; the toolset is off without it), COMPUTER_TOKEN
// (the Worker's OFFICE_TOKEN), COMPUTER_STEP_TIMEOUT_S (default and cap per command, 300).
//
// The report adds to tool-call logging:
//   - workspace hashes before and after each step, and the paths changed
//   - continuity: the hash before a step must equal the hash after the last logged step; the
//     toolset passes the hash it expects and the Worker reports a mismatch
//   - processes the command left running, killed and listed
//   - full stdout and stderr kept in the Core archive, with their size and SHA-256 here
//   - outgoing request counts and any unfinished egress records
//   - the unprivileged command UID and the exact Office intent hash
package computer

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/approval"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/tools"
)

func init() { tools.Register("computer", New) }

// Prefix of the manager's tool actions in the log (go/internal/office: managerToolPrefix).
const actionPrefix = "manager tool: "

type Computer struct {
	Base     *url.URL
	Token    string
	TimeoutS int
	HTTP     *http.Client

	mu     sync.Mutex
	log    tools.LogReader
	expect string // workspace hash after the last logged step
}

// New builds the toolset from settings; it is off without COMPUTER_URL and COMPUTER_TOKEN.
func New(env tools.Env) (tools.Toolset, string, error) {
	raw, token := env("COMPUTER_URL"), env("COMPUTER_TOKEN")
	if raw == "" || token == "" {
		return nil, "COMPUTER_URL or COMPUTER_TOKEN is not set", nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery || (u.Path != "" && u.Path != "/") {
		return nil, "", fmt.Errorf("COMPUTER_URL: want an https URL")
	}
	t := 300
	if v := env("COMPUTER_STEP_TIMEOUT_S"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 900 {
			return nil, "", fmt.Errorf("COMPUTER_STEP_TIMEOUT_S: want 1 to 900 seconds")
		}
		t = n
	}
	return &Computer{Base: u, Token: token, TimeoutS: t, HTTP: &http.Client{Transport: &http.Transport{}, Timeout: time.Duration(t+120) * time.Second}}, "", nil
}

func (c *Computer) Name() string   { return "computer" }
func (c *Computer) System() string { return "Cloudflare Sandbox (Coeternal Core)" }
func (c *Computer) Host() string   { return c.Base.Host }

func (c *Computer) Notes() string {
	return fmt.Sprintf("You have a Linux computer with a shell: Debian, git, Node 22 and wrangler, working directory /workspace. "+
		"Your files persist between tasks. Each command runs for at most %d seconds, and any process it starts is stopped when it ends, "+
		"so start a server and test it within one command. "+
		"The internet is reachable only through the office's proxy: package registries and GitHub. "+
		"Commands run without root privileges or Cloudflare credentials. Request Sites changes through the Office. "+
		"If a step reply is lost, use reconcile_workspace on its intent before doing any more work. Incomplete egress records require review.", c.TimeoutS)
}

func (c *Computer) Specs() []tools.Spec {
	return []tools.Spec{
		{Name: "run_command", Operation: "run",
			Description: "Run a bash command in /workspace. Returns exit code, stdout and stderr (the first 16 KiB each), and the files it changed.",
			Params: map[string]any{"command": tools.String("The bash command"),
				"timeout_s": tools.Integer(fmt.Sprintf("Seconds before it is stopped, 1 to %d (default %d)", c.TimeoutS, c.TimeoutS))},
			Required: []string{"command"}},
		{Name: "write_file", Operation: "update",
			Description: "Write a text file in /workspace, creating its directories. Replaces the file if it exists.",
			Params:      map[string]any{"path": tools.String("Path relative to /workspace"), "content": tools.String("The whole file, as text")},
			Required:    []string{"path", "content"}},
		{Name: "reconcile_workspace", Operation: "update",
			Description: "Recover a completed step report from its original intent. Never runs a command.",
			Params:      map[string]any{"intent_seq": tools.Integer("Original run_command or write_file intent sequence")},
			Required:    []string{"intent_seq"}},
		{Name: "read_file", Operation: "read",
			Description: "Read a text file in /workspace.",
			Params: map[string]any{"path": tools.String("Path relative to /workspace"),
				"max_bytes": tools.Integer("Most bytes to return, default 65536")},
			Required: []string{"path"}},
		{Name: "list_files", Operation: "read",
			Description: "List one directory in /workspace.",
			Params:      map[string]any{"path": tools.String("Directory relative to /workspace; empty for /workspace itself")}},
	}
}

// UseLog recovers the workspace hash the last logged step left, so continuity holds across
// office restarts.
func (c *Computer) UseLog(l tools.LogReader) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.log = l
	c.expect = LastWorkspace(l.All())
}

// LastWorkspace is the workspace hash after the newest successful run_command or write_file
// result in the log, or "" if there is none.
func LastWorkspace(all []entry.Entry) string {
	for i := len(all) - 1; i >= 0; i-- {
		e := all[i]
		if e["kind"] != "result" || e["role"] != "manager" || e["outcome"] != "success" {
			continue
		}
		a := entry.Str(e["action"])
		if a != actionPrefix+"run_command" && a != actionPrefix+"write_file" && a != actionPrefix+"reconcile_workspace" {
			continue
		}
		out, _ := e["output"].(map[string]any)
		res, _ := out["result"].(map[string]any)
		ws, _ := res["workspace"].(map[string]any)
		if h := entry.Str(ws["after"]); h != "" {
			return h
		}
	}
	return ""
}

func (c *Computer) Run(call tools.Call) (tools.Result, error) {
	a := call.Args
	switch call.Name {
	case "run_command":
		cmd := tools.Str(a, "command")
		if strings.TrimSpace(cmd) == "" || len(cmd) > 20000 {
			return tools.Result{}, fmt.Errorf("command must be 1 to 20000 characters")
		}
		t := c.TimeoutS
		if n, ok := tools.Int(a, "timeout_s"); ok && n >= 1 && int(n) < t {
			t = int(n)
		}
		return c.step("/run", call.IdempotencyKey, map[string]any{"command": cmd, "timeout_s": t})
	case "write_file":
		path, content := tools.Str(a, "path"), tools.Str(a, "content")
		if path == "" {
			return tools.Result{}, fmt.Errorf("path is required")
		}
		if len(content) > 2*1024*1024 {
			return tools.Result{}, fmt.Errorf("content is over 2 MiB")
		}
		return c.step("/files/write", call.IdempotencyKey, map[string]any{"path": path, "content": content})
	case "reconcile_workspace":
		return c.recover(call)
	case "read_file":
		body := map[string]any{"path": tools.Str(a, "path")}
		if n, ok := tools.Int(a, "max_bytes"); ok {
			body["max_bytes"] = n
		}
		out, err := c.post("/files/read", body)
		return tools.Result{Output: out}, err
	case "list_files":
		p := tools.Str(a, "path")
		if p == "" {
			p = "/workspace"
		}
		out, err := c.post("/files/list", map[string]any{"path": p})
		return tools.Result{Output: out}, err
	}
	return tools.Result{}, fmt.Errorf("no such tool %q", call.Name)
}

var digest = regexp.MustCompile("^[0-9a-f]{64}$")

// step runs one logged step and advances the expected workspace hash.
func (c *Computer) step(path, key string, body map[string]any) (tools.Result, error) {
	if !digest.MatchString(key) {
		return tools.Result{}, fmt.Errorf("no idempotency key: the office passes each intent's hash")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	// A recovered report advances continuity only after Office has logged it.
	if c.log != nil {
		c.expect = LastWorkspace(c.log.All())
	}
	body["step_key"] = key
	if c.expect != "" {
		body["expect"] = c.expect
	}
	out, err := c.post(path, body)
	if err != nil {
		return tools.Result{}, err
	}
	return c.report(out, key)
}

func object(v any) map[string]any { m, _ := v.(map[string]any); return m }

// Never resend the command, even if the worker has lost its result. Accept
// only an unresolved step of this computer under a current logged grant.
func (c *Computer) recover(call tools.Call) (tools.Result, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	deny := fmt.Errorf("no authorized unresolved step")
	n, ok := entry.Int(call.Args["intent_seq"])
	if !ok || len(call.Args) != 1 || c.log == nil || !digest.MatchString(call.IdempotencyKey) {
		return tools.Result{}, deny
	}
	rows := c.log.All()
	if n >= len(rows) {
		return tools.Result{}, deny
	}
	p, on, err := approval.InForce(rows)
	if approval.Refusal(p, on, err, call.Name) != nil {
		return tools.Result{}, deny
	}
	target := rows[n]
	key := entry.Str(target["entry_sha256"])
	isIntent := func(e entry.Entry) bool {
		return e["kind"] == "intent" && e["role"] == "manager" && e["outcome"] == "pending" && e["system"] == c.System() && e["via"] == c.Host()
	}
	if !digest.MatchString(key) || !isIntent(target) || (target["action"] != actionPrefix+"run_command" && target["action"] != actionPrefix+"write_file") {
		return tools.Result{}, deny
	}
	authorized := false
	for _, e := range rows[n+1:] {
		if e["entry_sha256"] == call.IdempotencyKey {
			in := object(e["input"])
			a, err := jcs.Decode([]byte(entry.Str(in["arguments_text"])))
			authorized = err == nil && isIntent(e) && e["operation"] == "update" && e["action"] == actionPrefix+call.Name && in["parameters_seq"] == float64(p.Seq) && len(object(a)) == 1 && object(a)["intent_seq"] == float64(n)
			continue
		}
		if e["role"] != "manager" || e["kind"] != "result" {
			continue
		}
		ref := object(e["refers_to"])
		if authorized || ref["seq"] == float64(n) && e["outcome"] != "unknown" {
			return tools.Result{}, deny
		}
		switch e["action"] {
		case actionPrefix + "run_command", actionPrefix + "write_file", actionPrefix + "reconcile_workspace":
			if e["outcome"] == "success" {
				return tools.Result{}, deny
			}
		}
	}
	if !authorized {
		return tools.Result{}, deny
	}
	out, err := c.post("/result", map[string]any{"step_key": key})
	if err != nil {
		return tools.Result{}, err
	}
	out["recovered_intent_seq"] = n
	c.expect = LastWorkspace(rows)
	return c.report(out, key)
}

func (c *Computer) report(out map[string]any, key string) (tools.Result, error) {
	ws, _ := out["workspace"].(map[string]any)
	before, after := entry.Str(ws["before"]), entry.Str(ws["after"])
	if out["step_key"] != key || out["command_uid"] != float64(1000) || out["interrupted"] != false || ws["continuity"] != true || !digest.MatchString(before) || !digest.MatchString(after) || c.expect != "" && before != c.expect {
		return tools.Result{}, fmt.Errorf("computer: unverified report or workspace discontinuity")
	}
	c.expect = after
	return tools.Result{Output: out}, nil
}

func (c *Computer) post(path string, body map[string]any) (map[string]any, error) {
	b, _ := json.Marshal(body)
	req, err := http.NewRequest("POST", c.Base.JoinPath(path).String(), bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	client := *c.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("computer: no confirmation")
	}
	defer res.Body.Close()
	if res.StatusCode == 401 {
		return nil, fmt.Errorf("computer: unauthorized")
	}
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("computer: HTTP %d", res.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, (8<<20)+1))
	if err != nil || len(raw) > 8<<20 {
		return nil, fmt.Errorf("computer: incomplete reply")
	}
	decoded, err := jcs.Decode(raw)
	out, ok := decoded.(map[string]any)
	if err != nil || !ok {
		return nil, fmt.Errorf("computer: invalid reply")
	}
	return out, nil
}
