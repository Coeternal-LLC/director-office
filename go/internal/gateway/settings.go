// Package gateway supervises the opt-in Office proxy. It has no company
// signing keys, authority ledger, supplier client or recovery policy.
package gateway

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

const (
	BodyLimit    = 4096
	gateHost     = "office-gate.invalid"
	dispatchHost = "office-dispatch.invalid"
)

var (
	hexKey        = regexp.MustCompile("^[a-f0-9]{64}$")
	label         = regexp.MustCompile("^[a-zA-Z0-9_.-]{1,80}$")
	bearer        = regexp.MustCompile("^[a-zA-Z0-9._~+/-]+=*$")
	pathChars     = regexp.MustCompile("^/[a-zA-Z0-9/._-]+$")
	errConfig     = errors.New("invalid gateway configuration")
	errCredential = errors.New("invalid private gateway credential")
)

type Settings struct {
	Listen, Origin, Account      string
	binary, pin, secret, manager string
}

// Protect registers secrets with the Office log guard before any public entry.
func (s *Settings) Protect(add func(string)) {
	add(s.secret)
	if s.manager != "" {
		add(s.manager)
	}
}

// BootstrapSecret supplies the validated value to the core over its startup pipe.
// Do not reopen the file after starting Caddy.
func (s *Settings) BootstrapSecret() string { return s.secret }

// ManagerToken is only for constructing the in-process Manager client.
func (s *Settings) ManagerToken() string { return s.manager }

func (s *Settings) Routes() map[string]any {
	route := func(method, path string) map[string]any {
		scope := map[string]any{"schema": "office-supplier/v1", "account": s.Account, "origin": s.Origin, "method": method, "path": path}
		hash, _ := jcs.Hash(scope) // Fixed string map.
		return map[string]any{"scope": scope, "scope_sha256": hash}
	}
	return map[string]any{"catalog": route("GET", "/catalog"), "draft": route("POST", "/draft")}
}

func credential(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", errCredential
	}
	f, err := os.Open(path)
	if err != nil {
		return "", errCredential
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !os.SameFile(info, st) || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 4096 {
		return "", errCredential
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	defer clear(raw)
	if err != nil || len(raw) > 4096 {
		return "", errCredential
	}
	token := strings.TrimRight(string(raw), "\r\n")
	if len(token) < 16 || !bearer.MatchString(token) {
		return "", errCredential
	}
	return token, nil
}

func pinned(path, pin string) bool {
	if !filepath.IsAbs(path) || !hexKey.MatchString(pin) {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return false
	}
	h := sha256.New()
	_, err = io.Copy(h, f)
	return err == nil && hex.EncodeToString(h.Sum(nil)) == pin
}

// ManagerHost is the exact authority accepted by the data listener. The
// wildcard binding is reserved for the explicitly isolated container port.
func ManagerHost(listen string) (string, error) {
	if listen == "0.0.0.0:8181" {
		return "office-gateway:8181", nil
	}
	addr, err := netip.ParseAddrPort(listen)
	if err != nil || addr.String() != listen || addr.Addr() != netip.MustParseAddr("127.0.0.1") {
		return "", errConfig
	}
	return listen, nil
}

// The initial supplier gateway accepts only an explicit loopback
// fixture origin. Never sign a broader scope than that adapter supports.
func supplier(origin, listen string) (string, error) {
	if _, err := ManagerHost(listen); err != nil {
		return "", err
	}
	target, ok := strings.CutPrefix(origin, "http://")
	addr, err := netip.ParseAddrPort(target)
	if !ok || err != nil || addr.String() != target || addr.Addr() != netip.MustParseAddr("127.0.0.1") ||
		addr.Port() == 0 || addr.Port() == netip.MustParseAddrPort(listen).Port() {
		return "", errConfig
	}
	return target, nil
}

// Load validates the executable and both private credentials before use.
func Load(get func(string) string) (*Settings, error) {
	path := get("GATEWAY_CADDY")
	if path == "" {
		for _, k := range []string{"GATEWAY_LISTEN", "GATEWAY_SUPPLIER", "GATEWAY_ACCOUNT", "GATEWAY_SECRET_FILE", "GATEWAY_MANAGER_FILE", "GATEWAY_CADDY_SHA256"} {
			if get(k) != "" {
				return nil, errConfig
			}
		}
		return nil, nil
	}
	binary, err := filepath.Abs(path)
	if err != nil {
		return nil, errConfig
	}
	binary, err = filepath.EvalSymlinks(binary)
	pin := get("GATEWAY_CADDY_SHA256")
	if err != nil || !pinned(binary, pin) {
		return nil, errors.New("unexpected Caddy executable")
	}
	s := &Settings{Listen: get("GATEWAY_LISTEN"), Origin: get("GATEWAY_SUPPLIER"), Account: get("GATEWAY_ACCOUNT"), binary: binary, pin: pin}
	if _, err := supplier(s.Origin, s.Listen); err != nil || !label.MatchString(s.Account) {
		return nil, errConfig
	}
	s.secret, err = credential(get("GATEWAY_SECRET_FILE"))
	if err != nil {
		return nil, err
	}
	if path := get("GATEWAY_MANAGER_FILE"); path != "" {
		s.manager, err = credential(path)
		if err != nil || !hexKey.MatchString(s.manager) || s.manager == s.secret || netip.MustParseAddrPort(s.Listen).Port() == 0 {
			return nil, errCredential
		}
	}
	for _, secret := range []string{s.secret, s.manager} {
		if secret != "" && (strings.Contains(s.Account, secret) || strings.Contains(s.Origin, secret)) {
			return nil, errConfig
		}
	}
	return s, nil
}
