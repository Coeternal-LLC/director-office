// Package computer gives the manager a Linux shell: the manager-computer Worker in Coeternal Core
// (ops/manager-computer), a Cloudflare Sandbox the office drives. The manager never reaches the
// sandbox directly; every command passes through here, so the office logs it before it runs and
// logs its full report after.
//
// Settings: COMPUTER_URL (the Worker's address; the toolset is off without it), COMPUTER_TOKEN
// (the Worker's OFFICE_TOKEN), COMPUTER_STEP_TIMEOUT_S (default and cap per command, 300).
//
// What the report adds to tool-call logging, so that nothing the manager does in the sandbox goes
// unrecorded:
//   - workspace hashes before and after each step, and the paths changed
//   - continuity: the hash before a step must equal the hash after the last logged step; the
//     toolset passes the hash it expects and the Worker reports a mismatch
//   - processes the command left running, killed and listed
//   - full stdout and stderr kept in the Core archive, with their size and SHA-256 here
//   - the count of outgoing requests, each recorded in the archive by the egress proxy
//   - the Cloudflare token the session used (id and name only), to match the Sites audit log
package computer

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Coeternal-LLC/director-office/internal/entry"
	"github.com/Coeternal-LLC/director-office/internal/tools"
)

func init() { tools.Register("computer", New) }

// Prefix of the manager's tool actions in the log (internal/office: managerToolPrefix).
const actionPrefix = "manager tool: "

type Computer struct {
	Base     *url.URL
	Token    string
	TimeoutS int
	HTTP     *http.Client

	mu     sync.Mutex
	expect string // workspace hash after the last logged step
}

// New builds the toolset from settings; it is off without COMPUTER_URL and COMPUTER_TOKEN.
func New(env tools.Env) (tools.Toolset, string, error) {
	raw, token := env("COMPUTER_URL"), env("COMPUTER_TOKEN")
	if raw == "" || token == "" {
		return nil, "COMPUTER_URL or COMPUTER_TOKEN is not set", nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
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
	return &Computer{Base: u, Token: token, TimeoutS: t, HTTP: &http.Client{Timeout: time.Duration(t+120) * time.Second}}, "", nil
}

func (c *Computer) Name() string   { return "computer" }
func (c *Computer) System() string { return "Cloudflare Sandbox (Coeternal Core)" }
func (c *Computer) Host() string   { return c.Base.Host }

func (c *Computer) Notes() string {
	return fmt.Sprintf("You have a Linux computer with a shell: Debian, git, Node 22 and wrangler, working directory /workspace. "+
		"Your files persist between tasks. Each command runs for at most %d seconds, and any process it starts is stopped when it ends, "+
		"so start a server and test it within one command. "+
		"The internet is reachable only through the office's proxy: package registries, GitHub and the Cloudflare API. "+
		"Use wrangler for Cloudflare, against the company's Sites account (CLOUDFLARE_ACCOUNT_ID is set); "+
		"the proxy adds your credentials, so never set or ask for a token. "+
		"For a storefront, run webfront init in an empty project folder, author index.html with write_file, "+
		"test it with webfront preview on localhost:8787, then run webfront publish <routed company hostname>. "+
		"For a site with server-side routes, write a module Worker and wrangler config in /workspace, "+
		"then run wrangler deploy --dispatch-namespace sites. Name the Worker after the routed hostname, "+
		"dropping leading www. and replacing dots with double hyphens. "+
		"Everything you run, write and send is recorded.", c.TimeoutS)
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
		if a != actionPrefix+"run_command" && a != actionPrefix+"write_file" {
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

// step runs one logged step and advances the expected workspace hash.
func (c *Computer) step(path, key string, body map[string]any) (tools.Result, error) {
	if len(key) != 64 {
		return tools.Result{}, fmt.Errorf("no idempotency key: the office passes each intent's hash")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	body["step_key"] = key
	if c.expect != "" {
		body["expect"] = c.expect
	}
	out, err := c.post(path, body)
	if err != nil {
		return tools.Result{}, err
	}
	if ws, ok := out["workspace"].(map[string]any); ok {
		if h := entry.Str(ws["after"]); h != "" {
			c.expect = h
		}
	}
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
	res, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("computer: %w", err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("computer: HTTP %d, not JSON", res.StatusCode)
	}
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("computer: HTTP %d: %s", res.StatusCode, entry.Str(out["error"]))
	}
	return out, nil
}
