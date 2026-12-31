package office

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	priv "github.com/Coeternal-LLC/director-office/go/internal/private"
	"os"
	"path/filepath"
	"strings"

	"github.com/Coeternal-LLC/director-office/go/internal/approval"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/gateway"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/leaks"
	"github.com/Coeternal-LLC/director-office/go/internal/model"
	"github.com/Coeternal-LLC/director-office/go/internal/tools"
)

// The manager is the hired operator: an outside model (through OpenRouter by default) that does
// the company's work with tools, under a brief. Every step is in the company log: the task
// (intent), each tool call (intent before it runs, result after), and the outcome (result). The
// Director does not approve each step; it periodically reviews the manager's record and decides
// whether to retain or replace it (Review).
//
// Tools come from toolsets (go/internal/tools), one per feature. The loop below is the same for all
// of them; a toolset only says what its tools are, what system it talks to, and how to run a call.

type Manager struct {
	Eligible func([]entry.Entry) bool
	// NewModel makes the manager model for an id at the manager endpoint. The id, and the step
	// limit, come from the operating parameters in force (approval.ManagerKeys), not code or
	// configuration: see current. When NewModel is nil, Model and MaxSteps are used as given.
	NewModel  func(id string) *model.Client
	Model     *model.Client
	Toolsets  []tools.Toolset
	BriefPath string
	MaxSteps  int
}

// DefaultManagerSteps is the step limit when the operating parameters set none.
const DefaultManagerSteps = 12

// current is the manager as the operating parameters in force make it: their model and step limit.
// With no manager model in force the manager cannot run.
func (m *Manager) current(all []entry.Entry) (*Manager, error) {
	if m.Eligible != nil && !m.Eligible(all) {
		return nil, errors.New("no current independent appointment")
	}
	c := *m
	p, ok, err := approval.InForce(all)
	settings := map[string]any{}
	if ok && err == nil {
		settings = p.Manager
	}
	if m.NewModel != nil {
		id, _ := settings["model"].(string)
		switch {
		case err != nil:
			return nil, fmt.Errorf("the manager's model is set in the operating parameters, which cannot be applied: %w", err)
		case strings.TrimSpace(id) == "":
			return nil, fmt.Errorf("no manager model is set in the operating parameters in force (manager.model)")
		}
		c.Model = m.NewModel(id)
	}
	if n, has := settings["max_steps"].(float64); has && n >= 1 {
		c.MaxSteps = int(n)
	} else if m.NewModel != nil || c.MaxSteps < 1 {
		c.MaxSteps = DefaultManagerSteps
	}
	if c.Model == nil {
		return nil, errors.New("manager model unavailable")
	}
	return &c, nil
}

// CurrentManager is the manager as the operating parameters in force make it (see current).
func (o *Office) CurrentManager() (*Manager, error) {
	if o.Manager == nil {
		return nil, fmt.Errorf("manager is not configured")
	}
	rows, err := o.Store.CheckedAll()
	if err != nil {
		return nil, err
	}
	return o.Manager.current(rows)
}

const (
	ManagerTaskAction = "manager task"
	managerToolPrefix = "manager tool: "
)

// tool finds a tool's spec and toolset by name.
func (m *Manager) tool(name string) (tools.Toolset, tools.Spec, bool) {
	for _, ts := range m.Toolsets {
		for _, s := range ts.Specs() {
			if s.Name == name {
				return ts, s, true
			}
		}
	}
	return nil, tools.Spec{}, false
}

func (m *Manager) schemas() []any {
	var out []any
	for _, ts := range m.Toolsets {
		for _, s := range ts.Specs() {
			out = append(out, s.Schema())
		}
	}
	return out
}

// permittedSchemas are the schemas of the tools the operating parameters permit.
func (m *Manager) permittedSchemas(p approval.Parameters, ok bool) []any {
	out := []any{}
	if !ok {
		return out
	}
	for _, ts := range m.Toolsets {
		for _, s := range ts.Specs() {
			if _, yes := p.Permits(s.Name); yes {
				out = append(out, s.Schema())
			}
		}
	}
	return out
}

// brief is the base brief plus each toolset's notes.
func (m *Manager) brief() (string, error) {
	text, err := os.ReadFile(m.BriefPath)
	if err != nil {
		return "", fmt.Errorf("reading the manager's brief: %w", err)
	}
	b := strings.TrimRight(string(text), "\n") + "\n"
	for _, ts := range m.Toolsets {
		if n := strings.TrimSpace(ts.Notes()); n != "" {
			b += "\n## Tools: " + ts.Name() + "\n\n" + n + "\n"
		}
	}
	return b, nil
}

// Describe is the manager's setup, for /identity.
func (m *Manager) Describe() map[string]any {
	d := map[string]any{}
	if m.Model != nil {
		d = m.Model.Describe()
	}
	var sets []any
	for _, ts := range m.Toolsets {
		var names []string
		for _, s := range ts.Specs() {
			names = append(names, s.Name)
		}
		sets = append(sets, map[string]any{"name": ts.Name(), "system": ts.System(), "host": ts.Host(), "tools": names})
	}
	return map[string]any{"model": d["model"], "base_url": d["base_url"], "params": d["params"],
		"max_steps": m.MaxSteps, "toolsets": sets}
}

func (o *Office) append(fields map[string]any) (entry.Entry, error) { return o.appendP(fields, nil) }

// appendP appends an entry with its private part (see appendEntryP).
func (o *Office) appendP(fields map[string]any, part *priv.Part) (entry.Entry, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.appendEntryP(fields, part)
}

// ManagerTask gives the manager a task and runs its tool loop to the end. It returns the task's
// intent and result entries.
func (o *Office) ManagerTask(caller, task string, context map[string]any) (intent, result entry.Entry, err error) {
	o.managerMu.Lock()
	defer o.managerMu.Unlock()
	if o.Manager == nil {
		return nil, nil, errors.New("manager is not configured")
	}
	rows, err := o.Store.CheckedAll()
	if err != nil {
		return nil, nil, err
	}
	m, err := o.Manager.current(rows)
	if err != nil {
		return nil, nil, err
	}
	if len(m.Toolsets) == 0 {
		return nil, nil, fmt.Errorf("manager has no tools")
	}
	text, err := m.brief()
	if err != nil {
		return nil, nil, err
	}
	sum := sha256.Sum256([]byte(text))
	id, err := m.idForBrief(text)
	if err != nil {
		return nil, nil, err
	}
	// The operating parameters in force when the task starts decide which tools are offered; each
	// call is checked again against those in force when it is made.
	params, paramsOK, paramsErr := approval.InForce(rows)
	edition := -1
	if paramsOK && paramsErr == nil {
		edition = params.Seq
	}
	offered := m.permittedSchemas(params, paramsOK && paramsErr == nil)
	paramsNote := map[string]any{"in_force": paramsOK && paramsErr == nil}
	if paramsOK && paramsErr == nil {
		paramsNote["seq"] = params.Seq
	} else if paramsErr != nil {
		paramsNote["problem"] = paramsErr.Error()
	}
	input := map[string]any{"brief": map[string]any{"path": filepath.Base(m.BriefPath), "sha256": hex.EncodeToString(sum[:]),
		"text": text}, "task": task, "context": context, "caller": caller, "manager_id": id,
		"tools": offered, "toolsets": m.Describe()["toolsets"], "operating_parameters": paramsNote}
	plain, err := jcs.Plain(input)
	if err != nil {
		return nil, nil, err
	}
	ref, _ := jcs.Hash(plain)
	d := m.Model.Describe()
	intent, err = o.append(map[string]any{"kind": "intent", "operation": "run", "action": ManagerTaskAction,
		"role": "manager", "system": d["model"], "via": hostOf(entry.Str(d["base_url"])), "outcome": "pending",
		"input": plain, "reference": ref})
	if err != nil {
		return nil, nil, err
	}
	taskSeq, _ := entry.Int(intent["seq"])
	req, _ := jcs.Marshal(map[string]any{"task": task, "context": context})
	messages := []map[string]any{{"role": "system", "content": text}, {"role": "user", "content": string(req)}}
	finish := func(outcome string, output any, call model.Call) (entry.Entry, error) {
		return o.append(map[string]any{"kind": "result", "operation": "run", "action": ManagerTaskAction,
			"role": "manager", "system": d["model"], "via": hostOf(entry.Str(d["base_url"])), "outcome": outcome,
			"refers_to": map[string]any{"seq": taskSeq, "relation": "completes"}, "output": output, "model_call": call})
	}
	var done []string
	for step := 0; step < m.MaxSteps; step++ {
		opts := map[string]any{"tools": offered, "tool_choice": "auto"}
		if len(offered) == 0 {
			opts = nil // nothing permitted: the model can only report
		}
		// Check a single fresh snapshot before the first model call and
		// every subsequent step. A changed ID cannot reopen old authority.
		latest, readErr := o.Store.CheckedAll()
		now, ok, pe := approval.InForce(latest)
		refusal := ""
		switch replaced := replacementSince(latest, edition); {
		case readErr != nil:
			refusal = "manager standing unavailable"
		case replaced >= 0:
			refusal = fmt.Sprintf("replacement at seq %d requires new operating parameters", replaced)
		case pe != nil || ok != paramsOK || ok && now.Seq != edition || m.Eligible != nil && (!ok || !m.Eligible(latest)):
			refusal = "appointment or parameters changed"
		}
		if refusal != "" {
			result, err = finish("failure", map[string]any{"refused": refusal}, nil)
			return intent, result, err
		}
		call, cerr := m.Model.CompleteWith(messages, opts)
		if cerr != nil {
			if ce, ok := cerr.(*model.CallError); ok {
				call = ce.Call
			}
			result, err = finish("failure", map[string]any{"error": "manager call failed", "tool_calls": done}, call)
			return intent, result, err
		}
		msg := firstMessage(call["response"])
		calls, _ := msg["tool_calls"].([]any)
		if len(calls) == 0 {
			answer := entry.Str(msg["content"])
			if strings.TrimSpace(answer) == "" {
				result, err = finish("failure", map[string]any{"error": "the model ended without a report",
					"tool_calls": done}, call)
			} else {
				result, err = finish("success", map[string]any{"answer": answer, "tool_calls": done}, call)
			}
			return intent, result, err
		}
		messages = append(messages, assistantTurn(msg))
		for i, tc := range calls {
			tcm, _ := tc.(map[string]any)
			fn, _ := tcm["function"].(map[string]any)
			name := entry.Str(fn["name"])
			var args map[string]any
			argErr := json.Unmarshal([]byte(entry.Str(fn["arguments"])), &args)
			in := map[string]any{"task_seq": taskSeq, "tool": name, "arguments_text": entry.Str(fn["arguments"]),
				"tool_call_id": tcm["id"]}
			auth, cited := entry.Int(args[approval.SeqArg])
			if cited {
				in[approval.SeqArg] = auth
			}
			cp, cpOK, cpErr := approval.InForce(o.Store.All())
			limits, _ := cp.Permits(name)
			paramErr := approval.Refusal(cp, cpOK, cpErr, name)
			if paramErr == nil {
				in["parameters_seq"] = cp.Seq
			}
			var mc any
			if i == 0 {
				mc = call // the model call that asked for these tool calls
			}
			tref, _ := jcs.Hash(in)
			ts, spec, known := m.tool(name)
			system, via, op := "none", "", "read"
			if known {
				system, via, op = ts.System(), ts.Host(), spec.Operation
			}
			ti, err := o.append(map[string]any{"kind": "intent", "operation": op,
				"action": managerToolPrefix + name, "role": "manager", "system": system,
				"via": via, "outcome": "pending", "input": in, "reference": tref, "model_call": mc})
			if err != nil {
				return intent, nil, err
			}
			var res tools.Result
			var runErr error
			recorded, _ := ti["input"].(map[string]any)
			called := false
			switch {
			case argErr != nil:
				runErr = fmt.Errorf("arguments are not a JSON object: %v", argErr)
			case !known:
				runErr = fmt.Errorf("no such tool %q", name)
			case paramErr != nil:
				runErr = paramErr
			case cited && recorded[approval.SeqArg] != float64(auth), !o.managerDelegationCurrent(taskSeq, ti):
				runErr = errors.New("manager delegation unavailable, replaced or approval already spent")
			default:
				key := entry.Str(ti["entry_sha256"])
				if runErr == nil {
					called = true
					res, runErr = ts.Run(tools.Call{Name: name, Args: args, IdempotencyKey: key, Limits: limits})
				}
			}
			// Only send the public result. Anything the model receives can reappear in
			// reasoning, reports, or later tool calls, all of which are public.
			pubOut, _, openings := tools.WithholdOpen(res.Output)
			outcome, output := "success", map[string]any{"result": pubOut}
			if runErr != nil {
				switch {
				case errors.Is(runErr, gateway.ErrUnknown):
					outcome, output = "unknown", map[string]any{"error": gateway.ErrUnknown.Error()}
				case !called || errors.Is(runErr, approval.ErrNotDispatched):
					outcome, output = "failure", map[string]any{"error": runErr.Error(), "not_dispatched": true}
				case op == "read":
					outcome, output = "failure", map[string]any{"error": runErr.Error()}
				default:
					outcome, output = "unknown", map[string]any{"error": "unconfirmed tool outcome. Reconcile before any retry"}
				}
			}
			tseq, _ := entry.Int(ti["seq"])
			var amount any
			if res.Amount != "" && runErr == nil {
				amount = res.Amount
			}
			var outPart *priv.Part
			if runErr == nil && len(openings) > 0 {
				outPart = &priv.Part{Openings: openings}
			}
			tr, err := o.appendP(map[string]any{"kind": "result", "operation": op,
				"action": managerToolPrefix + name, "role": "manager", "system": system,
				"via": via, "outcome": outcome, "refers_to": map[string]any{"seq": tseq, "relation": "completes"},
				"output": output, "amount": amount}, outPart)
			if err != nil {
				return intent, nil, err
			}
			done = append(done, fmt.Sprintf("%s (seq %v, %s)", name, tr["seq"], outcome))
			// The manager sees what its tool returned; the log redacts personal data in it (redactManager).
			seen, _ := o.Guard.Clean(output)
			content, _ := json.Marshal(seen)
			messages = append(messages, map[string]any{"role": "tool", "tool_call_id": tcm["id"], "content": string(content)})
		}
	}
	result, err = finish("failure", map[string]any{"error": fmt.Sprintf("stopped after %d steps", m.MaxSteps),
		"tool_calls": done}, nil)
	return intent, result, err
}

// redactManager takes personal data (go/internal/leaks) out of a manager entry before it is signed.
// A shell prints whatever it prints, such as the addresses in a git log, and a signed entry
// holding one would stop the public log. Each changed part keeps a withheld marker for its
// original, which goes in the entry's private file. Task intents are left alone: they hold the
// office's brief and the caller's own words.
func (o *Office) redactManager(fields map[string]any, part *priv.Part) (map[string]any, *priv.Part, error) {
	allow := leaks.Allow{Addresses: map[string]bool{}, Emails: map[string]bool{}}
	allow.AllowAttested(o.Store.All())
	if o.Manager != nil {
		if b, err := o.Manager.brief(); err == nil {
			allow.AllowText(b)
		}
	}
	plain, err := jcs.Plain(fields)
	if err != nil {
		return nil, nil, err
	}
	if len(leaks.Scan("", plain, allow)) == 0 {
		return fields, part, nil
	}
	f := plain.(map[string]any)
	p := priv.Part{}
	if part != nil {
		p = *part
	}
	redact := func(in map[string]any, key, original string) error {
		if in[key] == nil || len(leaks.Scan("", in[key], allow)) == 0 {
			return nil
		}
		marker, opening, err := priv.Commit(in[key])
		if err != nil {
			return err
		}
		in[key] = leaks.Redact(in[key], allow)
		if m, ok := in[key].(map[string]any); ok && original == "" {
			m["original"] = marker
		} else {
			in[original] = marker
		}
		p.Openings = append(p.Openings, opening)
		return nil
	}
	if err := redact(f, "input", ""); err != nil {
		return nil, nil, err
	}
	if f["kind"] == "intent" && f["input"] != nil { // an intent's reference is its input's hash
		if f["reference"], err = jcs.Hash(f["input"]); err != nil {
			return nil, nil, err
		}
	}
	if err := redact(f, "output", ""); err != nil {
		return nil, nil, err
	}
	if mc, ok := f["model_call"].(map[string]any); ok {
		if err := redact(mc, "response", "response_original"); err != nil {
			return nil, nil, err
		}
		if body := mc["request_body"]; body != nil && len(leaks.Scan("", body, allow)) != 0 {
			p.RequestBody = body // request_sha256 still commits to it
			mc["request_body"], mc["request_body_public"] = nil, leaks.Redact(body, allow)
		}
	}
	return f, &p, nil
}

func firstMessage(resp any) map[string]any {
	r, _ := resp.(map[string]any)
	choices, _ := r["choices"].([]any)
	if len(choices) == 0 {
		return map[string]any{}
	}
	c, _ := choices[0].(map[string]any)
	m, _ := c["message"].(map[string]any)
	if m == nil {
		return map[string]any{}
	}
	return m
}

// assistantTurn is the assistant message to send back: content and tool calls only.
func assistantTurn(msg map[string]any) map[string]any {
	out := map[string]any{"role": "assistant", "content": msg["content"], "tool_calls": msg["tool_calls"]}
	if out["content"] == nil {
		out["content"] = ""
	}
	return out
}

// A Manager can be replaced while the model is answering. Check the logged
// task and the individual tool intent against the same current delegation.
// The gateway rechecks its own authorization immediately before dispatch.
func (o *Office) managerDelegationCurrent(taskSeq int, intent entry.Entry) bool {
	rows, err := o.Store.CheckedAll()
	if err != nil || taskSeq < 0 || taskSeq >= len(rows) {
		return false
	}
	current, ok, err := approval.InForce(rows)
	if err != nil || !ok || current.Seq >= taskSeq || replacementSince(rows, current.Seq) >= 0 {
		return false
	}
	if o.Manager != nil && o.Manager.Eligible != nil && !o.Manager.Eligible(rows) {
		return false
	}
	in, _ := intent["input"].(map[string]any)
	task, _ := rows[taskSeq]["input"].(map[string]any)
	params, _ := task["operating_parameters"].(map[string]any)
	if _, id := managerTaskOf(rows, taskSeq); id == "" || rows[taskSeq]["action"] != ManagerTaskAction ||
		in["parameters_seq"] != float64(current.Seq) || params["in_force"] != true || params["seq"] != float64(current.Seq) {
		return false
	}
	if auth, cited := entry.Int(in[approval.SeqArg]); cited && intent["operation"] != "read" {
		return approval.Used(rows, auth, entry.Str(in["tool"]), entry.Str(intent["entry_sha256"])) == nil
	}
	return true
}
