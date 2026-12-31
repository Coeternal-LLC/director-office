// Package evidence binds independently reviewed private material to one Office
// action. The Office writer owns admission, cumulative limits and replay.
package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/action"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
)

const Max = 1<<53 - 1

var Denied = errors.New("obligation not verified")
var Uncertain = errors.New("unconfirmed outcome, reconcile against the reserved instruction")

func ID(s string) bool {
	return len(s) > 0 && len(s) <= 64 && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") == ""
}
func Digest(s string) bool {
	return len(s) == 64 && strings.Trim(s, "0123456789abcdef") == "" && strings.Trim(s, "0") != ""
}
func SHA(b []byte) string { d := sha256.Sum256(b); return hex.EncodeToString(d[:]) }

func Decode(b []byte, out any) error {
	if len(b) > 8<<20 || jcs.Exact(b, out) != nil {
		return Denied
	}
	return nil
}

type Profile struct {
	Company string                     `json:"company"`
	Account string                     `json:"account"`
	Project string                     `json:"project"`
	Keys    map[string]string          `json:"keys"`
	Routes  map[string]json.RawMessage `json:"routes"`
}
type Proof struct {
	Role      string `json:"role"`
	Issued    int64  `json:"issued"`
	Until     int64  `json:"until"`
	Record    string `json:"record"`
	Signature string `json:"signature"`
}
type Request struct {
	Op     string          `json:"op"`
	ID     string          `json:"id"`
	Body   json.RawMessage `json:"body"`
	Proofs []Proof         `json:"proofs"`
}
type Office struct {
	Profile
	Pin string
	// Test fixtures can substitute time and simulate withdrawal during I/O.
	Clock     func() time.Time
	Available func() bool
	Check     func(context.Context, string) error
}

func read(path string) ([]byte, error) {
	stat, err := os.Lstat(path)
	if err != nil || !stat.Mode().IsRegular() || stat.Size() > 1<<20 || stat.Mode().Perm()&0077 != 0 {
		return nil, Denied
	}
	return os.ReadFile(path)
}

func Load(env func(string) string, check func(context.Context, string) error) (*Office, error) {
	path, pin := env("OFFICE_OBLIGATIONS"), env("OFFICE_OBLIGATIONS_SHA256")
	if path == "" && pin == "" {
		return nil, nil
	}
	if !filepath.IsAbs(path) || !Digest(pin) {
		return nil, Denied
	}
	raw, err := read(path)
	var config Profile
	if err != nil || SHA(raw) != pin || Decode(raw, &config) != nil || !ID(config.Account) || !ID(config.Project) ||
		(config.Company != "spirit" && config.Company != "creator") {
		return nil, Denied
	}
	keys := map[string]bool{}
	for role, line := range config.Keys {
		key, err := signing.ParsePublicKeyLine(line)
		if err != nil || !ID(role) || keys[string(key)] {
			return nil, Denied
		}
		keys[string(key)] = true
	}
	current := func() bool {
		_, stopped := os.Lstat(path + ".halt")
		b, e := read(path)
		return os.IsNotExist(stopped) && e == nil && SHA(b) == pin
	}
	return &Office{Profile: config, Pin: pin, Clock: time.Now, Available: current, Check: check}, nil
}

func (o *Office) Verify(role, domain string, statement any, signature string) error {
	k, err := signing.ParsePublicKeyLine(o.Keys[role])
	if err != nil {
		return Denied
	}
	b, e := jcs.Marshal(statement)
	if e != nil || signing.SSHVerify(k, "coeternal-office-"+domain+"-v1", b, signature) != nil {
		return Denied
	}
	return nil
}

func (o *Office) Statement(r Request, p Proof) (any, error) {
	body, err := jcs.Canonicalize(r.Body)
	if err != nil {
		return nil, Denied
	}
	return map[string]any{"scope": o.Pin, "op": r.Op, "id": r.ID, "body_sha256": SHA(body),
		"role": p.Role, "issued": p.Issued, "until": p.Until, "record": p.Record}, nil
}

type Job struct {
	*Office
	Request
	Context context.Context
	Run     action.Run
}

// Do uses the stable underlying ID, never a fresh approval ID or timestamp.
// The independent reviewer and any other required roles attest to the entire body.
func (j Job) Do(capability, operation, unit string, amount int64, roles []string, fn func(string) (any, error)) (any, error) {
	if !ID(j.ID) || amount < 0 || amount > Max || (amount == 0) != (unit == "") || len(roles) == 0 ||
		len(j.Proofs) != len(roles) || j.Run == nil || j.Check == nil || !j.Available() {
		return nil, Denied
	}
	now := j.Clock().Unix()
	deadline := now + 300
	required := map[string]bool{}
	for _, role := range roles {
		required[role] = true
	}
	for _, p := range j.Proofs {
		statement, err := j.Statement(j.Request, p)
		if err != nil || !required[p.Role] || !Digest(p.Record) || p.Issued <= 0 || p.Issued > now ||
			p.Until <= now || p.Until > p.Issued+300 || j.Verify(p.Role, "obligation", statement, p.Signature) != nil {
			return nil, Denied
		}
		delete(required, p.Role)
		deadline = min(deadline, p.Until)
	}
	key, e := jcs.Hash([]string{"office-obligation/v1", j.Company, j.Project, j.Account, operation, j.ID})
	if e != nil || len(required) != 0 {
		return nil, Denied
	}
	plan := action.Plan{Capability: capability, Company: j.Company, Account: j.Account, Operation: operation, Unit: unit,
		Amount: amount, Key: key, Payload: map[string]any{"profile_sha256": j.Pin, "request": j.Request}}
	return j.Run(plan, func(id string) (any, error) {
		if j.Current(id) != nil || j.Clock().Unix() >= deadline {
			return nil, Denied
		}
		return fn(id)
	})
}
func (j Job) Current(id string) error {
	if j.Context.Err() != nil || !j.Available() || j.Check == nil || j.Check(j.Context, id) != nil || !j.Available() || j.Context.Err() != nil {
		return Denied
	}
	now := j.Clock().Unix()
	for _, p := range j.Proofs {
		if now < p.Issued || now >= p.Until {
			return Denied
		}
	}
	return nil
}
