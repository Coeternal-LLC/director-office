// Package gateway supplies only two fixed Manager tools over the local Caddy
// listener. It cannot contact the supplier or write the company log.
package gateway

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"reflect"
	"regexp"
	"strconv"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/approval"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	proxy "github.com/Coeternal-LLC/director-office/go/internal/gateway"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/tools"
)

const (
	catalog = "gateway_catalog"
	draft   = "gateway_draft"
)

var (
	// ErrUnknown means the operation may have been accepted. Never turn
	// an uncertain transport or receipt into authorization to retry.
	ErrUnknown = proxy.ErrUnknown
	denied     = errors.New("no current signed Manager authorization for this request")
	digest     = regexp.MustCompile("^[a-f0-9]{64}$")
	label      = regexp.MustCompile("^[a-zA-Z0-9_.-]{1,80}$")
)

type object = map[string]any

func obj(v any) object  { m, _ := v.(object); return m }
func array(v any) []any { a, _ := v.([]any); return a }

type manager struct {
	client                        *http.Client
	endpoint, host, token, holder string
	log                           tools.LogReader
}

func init() { tools.Register("gateway", build) }

func build(get tools.Env) (tools.Toolset, string, error) {
	if get("GATEWAY_MANAGER_FILE") == "" {
		return nil, "GATEWAY_MANAGER_FILE not configured", nil
	}
	cfg, err := proxy.Load(get)
	if err != nil {
		return nil, "", err
	}
	if cfg == nil {
		return nil, "", denied
	}
	ts, err := New(cfg.Listen, cfg.ManagerToken())
	return ts, "", err
}

func New(listen, token string) (tools.Toolset, error) {
	host, err := proxy.ManagerHost(listen)
	if err != nil || !digest.MatchString(token) {
		return nil, denied
	}
	port := netip.MustParseAddrPort(listen).Port()
	if port == 0 {
		return nil, errors.New("gateway Manager tools need a fixed port")
	}
	hash := sha256.Sum256([]byte(token))
	return &manager{client: &http.Client{
		Transport:     &http.Transport{DisableCompression: true, DisableKeepAlives: true},
		Timeout:       210 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, endpoint: "http://127.0.0.1:" + strconv.Itoa(int(port)), host: host, token: token, holder: hex.EncodeToString(hash[:])}, nil
}

func (m *manager) Name() string               { return "gateway" }
func (m *manager) System() string             { return "gateway" }
func (m *manager) Host() string               { return m.host }
func (m *manager) UseLog(log tools.LogReader) { m.log = log }
func (m *manager) Notes() string {
	return "Manager only. Cite the sequence of an authorized gateway_grant decision. Drafts use the exact public body in that grant. If the outcome is unknown, ask the operator to reconcile the logged intent before any further attempt."
}
func (m *manager) Specs() []tools.Spec {
	spec := func(name, operation, description string) tools.Spec {
		return tools.Spec{Name: name, Operation: operation, Description: description,
			Params:   object{approval.SeqArg: object{"type": "integer", "description": "Sequence of the Director's gateway_grant decision"}},
			Required: []string{approval.SeqArg},
			Limits:   map[string]string{"scope_sha256": "Exact approved gateway route digest", "manager_sha256": "SHA-256 of the assigned Manager credential"}}
	}
	return []tools.Spec{
		spec(catalog, "read", "Read the approved public supplier catalog through the Office gateway."),
		spec(draft, "create", "Create the exact approved unpublished supplier draft once."),
	}
}

func (m *manager) history() ([]entry.Entry, error) {
	if reader, ok := m.log.(interface{ CheckedAll() ([]entry.Entry, error) }); ok {
		return reader.CheckedAll()
	}
	return m.log.All(), nil
}

func (m *manager) Run(call tools.Call) (tools.Result, error) {
	// The Director can run read tools while holding the writer lock. This
	// refusal must precede any log read or request back into that writer.
	if call.IdempotencyKey == "" || m.log == nil {
		return tools.Result{}, denied
	}
	rows, err := m.history()
	if err != nil {
		return tools.Result{}, denied
	}
	checked := m.authorize(call, rows)
	if checked == nil {
		return tools.Result{}, denied
	}
	return checked.submit()
}

type checkedCall struct {
	manager       *manager
	prefix        int
	head          string
	authorization int
	input         object
	account       string
	body          []byte
}

func (m *manager) authorize(call tools.Call, rows []entry.Entry) *checkedCall {
	method, path, operation := "GET", "/catalog", "read"
	switch call.Name {
	case catalog:
	case draft:
		method, path, operation = "POST", "/draft", "create"
	default:
		return nil
	}
	seq, ok := entry.Int(call.Args[approval.SeqArg])
	if !ok || len(call.Args) != 1 {
		return nil
	}
	pos := len(rows) - 1
	for pos >= 0 && rows[pos]["entry_sha256"] != call.IdempotencyKey {
		pos--
	}
	if pos < 0 || seq >= pos {
		return nil
	}
	for _, e := range rows[pos+1:] {
		if obj(e["refers_to"])["seq"] == float64(pos) ||
			(e["kind"] == "intent" && e["action"] == "gateway request" && obj(e["input"])[approval.SeqArg] == float64(seq)) {
			return nil
		}
	}
	intent := rows[pos]
	in := obj(intent["input"])
	args, err := jcs.Decode([]byte(entry.Str(in["arguments_text"])))
	if err != nil || !reflect.DeepEqual(args, call.Args) || intent["role"] != "manager" || intent["kind"] != "intent" ||
		intent["outcome"] != "pending" || intent["action"] != "manager tool: "+call.Name || intent["system"] != m.System() ||
		intent["via"] != m.host || intent["operation"] != operation || in["tool"] != call.Name {
		return nil
	}

	params, on, err := approval.InForce(rows)
	taskSeq, valid := entry.Int(in["task_seq"])
	if err != nil || !on || !valid || taskSeq >= pos || params.Seq >= taskSeq || in["parameters_seq"] != float64(params.Seq) ||
		!reflect.DeepEqual(params.Tools[call.Name], call.Limits) {
		return nil
	}
	task := rows[taskSeq]
	taskInput := obj(task["input"])
	active := obj(taskInput["operating_parameters"])
	if task["kind"] != "intent" || task["role"] != "manager" || task["action"] != "manager task" ||
		task["operation"] != "run" || task["outcome"] != "pending" || active["seq"] != float64(params.Seq) || active["in_force"] != true {
		return nil
	}
	offered := false
	for _, item := range array(taskInput["tools"]) {
		if obj(obj(item)["function"])["name"] == call.Name {
			offered = true
			break
		}
	}
	if !offered {
		return nil
	}
	for _, e := range rows[taskSeq+1:] {
		if obj(e["refers_to"])["seq"] == float64(taskSeq) {
			return nil
		}
	}

	// These are client-side checks of the public terms. The Rust core
	// independently verifies current authority at reservation and dispatch.
	grant, err := approval.Find(rows, seq, "gateway_grant")
	if err != nil || params.Seq >= grant.RequestSeq {
		return nil
	}
	p := grant.Proposal
	scope := obj(p["scope"])
	account := entry.Str(scope["account"])
	hash, err := jcs.Hash(scope)
	if err != nil || len(scope) != 5 || scope["schema"] != "office-supplier/v1" || scope["method"] != method || scope["path"] != path ||
		!label.MatchString(account) || entry.Str(scope["origin"]) == "" || p["scope_sha256"] != hash || p["manager_sha256"] != m.holder ||
		!reflect.DeepEqual(call.Limits, object{"scope_sha256": hash, "manager_sha256": m.holder}) {
		return nil
	}
	_, hasID := p["operation_id"]
	_, hasDigest := p["body_sha256"]
	_, hasBody := p["body"]
	if !hasID || !hasDigest || !((len(p) == 8 && hasBody) || (len(p) == 7 && !hasBody)) {
		return nil
	}
	var body []byte
	if call.Name == draft {
		if !digest.MatchString(entry.Str(p["operation_id"])) {
			return nil
		}
		body, err = jcs.Encode(p["body"])
		sum := sha256.Sum256(body)
		if err != nil || !proxy.ValidDraft(body, account) || p["body_sha256"] != hex.EncodeToString(sum[:]) {
			return nil
		}
		for _, e := range rows {
			if e["kind"] == "intent" && e["action"] == "gateway request" && obj(e["input"])["operation_id"] == p["operation_id"] {
				return nil
			}
		}
	} else if p["operation_id"] != nil || p["body"] != nil || p["body_sha256"] != nil {
		return nil
	}
	for n := seq + 1; n < len(rows); n++ {
		if rev, err := approval.Find(rows, n, "gateway_revoke"); err == nil && rev.Proposal[approval.SeqArg] == float64(seq) {
			return nil
		}
	}
	if len(entry.VerifyChain(rows, true)) != 0 || !proxy.ActiveAt(p, time.Now()) {
		return nil
	}
	return &checkedCall{manager: m, prefix: len(rows), head: entry.Str(rows[len(rows)-1]["entry_sha256"]),
		authorization: seq, account: account, body: body, input: object{approval.SeqArg: float64(seq),
			"authorization_sha256": rows[seq]["entry_sha256"], "scope_sha256": hash, "manager_sha256": m.holder,
			"body_sha256": p["body_sha256"], "operation_id": p["operation_id"]}}
}

func (c *checkedCall) submit() (tools.Result, error) {
	m := c.manager
	var req *http.Request
	var err error
	if c.body == nil {
		req, err = http.NewRequest("GET", m.endpoint+"/catalog", nil)
	} else {
		req, err = http.NewRequest("POST", m.endpoint+"/draft", bytes.NewReader(c.body))
	}
	if err != nil {
		return tools.Result{}, denied
	}
	if c.body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Host = m.host
	req.Header.Set("Authorization", "Bearer "+m.token)
	req.Header.Set("X-Office-Approval", strconv.Itoa(c.authorization))
	response, err := m.client.Do(req)
	if err != nil {
		return tools.Result{}, ErrUnknown
	}
	defer response.Body.Close()
	if response.StatusCode >= 400 && response.StatusCode < 500 {
		return tools.Result{}, errors.New("gateway denied the request")
	}
	if response.StatusCode != 200 {
		return tools.Result{}, ErrUnknown
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 131073))
	defer clear(raw)
	if err != nil || len(raw) > 131072 {
		return tools.Result{}, ErrUnknown
	}
	reply, err := jcs.Decode(raw)
	if err != nil {
		return tools.Result{}, ErrUnknown
	}
	rows, err := m.history()
	if err != nil {
		return tools.Result{}, ErrUnknown
	}
	out := c.confirm(rows, obj(reply))
	if out == nil {
		return tools.Result{}, ErrUnknown
	}
	return tools.Result{Output: out}, nil
}

func (c *checkedCall) confirm(rows []entry.Entry, reply object) object {
	seq, ok := entry.Int(reply["intent_seq"])
	if !ok || seq < c.prefix || seq >= len(rows) || rows[c.prefix-1]["entry_sha256"] != c.head {
		return nil
	}
	intent := rows[seq]
	result := obj(reply["result"])
	if result == nil || intent["kind"] != "intent" || intent["role"] != "service" || intent["system"] != "gateway" ||
		intent["via"] != "caddy" || intent["action"] != "gateway request" || !reflect.DeepEqual(intent["input"], c.input) {
		return nil
	}
	var receipt entry.Entry
	for _, e := range rows[seq+1:] {
		link := obj(e["refers_to"])
		if link["seq"] == float64(seq) && link["relation"] != "follows" {
			if receipt != nil || link["relation"] != "completes" || len(link) != 2 {
				return nil
			}
			receipt = e
		}
	}
	hash, err := jcs.Hash(result)
	proof := obj(receipt["output"])
	if err != nil || receipt["kind"] != "result" || receipt["role"] != "service" || receipt["system"] != "gateway" ||
		receipt["action"] != "gateway request" || receipt["outcome"] != "success" ||
		proof["intent_sha256"] != intent["entry_sha256"] || proof["operation_id"] != c.input["operation_id"] ||
		proof["receipt_sha256"] != hash || len(entry.VerifyChain(rows, true)) != 0 {
		return nil
	}

	out := object{"intent_seq": float64(seq), "status": "success", "receipt_sha256": hash}
	if c.body == nil {
		if items, ok := result["items"].([]any); ok && len(items) <= 128 {
			valid := true
			for _, v := range items {
				if !label.MatchString(entry.Str(v)) {
					valid = false
					break
				}
			}
			if valid {
				out["items"] = items
			}
		}
	} else {
		if result["operation_id"] != c.input["operation_id"] || result["status"] != "accepted" ||
			result["account"] != c.account || result["body_sha256"] != c.input["body_sha256"] {
			return nil
		}
		out["operation_id"] = c.input["operation_id"]
		out["status"] = "accepted"
	}
	if raw, err := jcs.Marshal(out); err != nil || bytes.Contains(raw, []byte(c.manager.token)) {
		return nil
	}
	return out
}
