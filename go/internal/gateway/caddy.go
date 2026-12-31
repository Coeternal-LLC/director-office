package gateway

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"
)

const childMarker = "OFFICE_PRIVATE_GATEWAY_MONITOR"

var errProxy = errors.New("Caddy unavailable")

// Caddy's supervisor holds the only live copy of the Caddy stdin config.
// A private pipe ties its lifetime to this process even after a forced exit.
type Caddy struct {
	Address, Dispatch string
	lease             io.WriteCloser
	done              chan struct{}
	once              sync.Once
}

func (c *Caddy) Alive() bool {
	select {
	case <-c.done:
		return false
	default:
		return true
	}
}

func (c *Caddy) Close() error {
	c.once.Do(func() { _ = c.lease.Close() })
	<-c.done
	return nil
}

type launch struct {
	Binary, Pin, Address, Gate, Origin, Secret string
}

func privateSocket(path string) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || !pathChars.MatchString(path) {
		return false
	}
	dir, err := os.Lstat(filepath.Dir(path))
	if err != nil || !dir.IsDir() || dir.Mode().Perm() != 0700 {
		return false
	}
	info, err := os.Lstat(path)
	return err == nil && info.Mode()&os.ModeSocket != 0
}

func bindAddress(listen string) (string, error) {
	if _, err := ManagerHost(listen); err != nil {
		return "", err
	}
	deadline := time.Now().Add(time.Second)
	for {
		l, err := net.Listen("tcp4", listen)
		if err == nil {
			address := l.Addr().String()
			return address, l.Close()
		}
		if !errors.Is(err, syscall.EADDRINUSE) || time.Now().After(deadline) {
			return "", errProxy
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Start forwards only to an already bound private Unix socket. The process
// owner supplies the signed core's intake, never an address from a tool call.
func (s *Settings) Start(gateSocket string) (*Caddy, error) {
	if !privateSocket(gateSocket) {
		return nil, errConfig
	}
	address, err := bindAddress(s.Listen)
	if err != nil {
		return nil, err
	}
	binary, err := os.Executable()
	if err != nil {
		return nil, errProxy
	}
	cmd := exec.Command(binary, "--gateway-child")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Env = []string{childMarker + "=1"}
	lease, err := cmd.StdinPipe()
	if err != nil {
		return nil, errProxy
	}
	ready, err := cmd.StdoutPipe()
	if err != nil {
		lease.Close()
		return nil, errProxy
	}
	if cmd.Start() != nil {
		lease.Close()
		ready.Close()
		return nil, errProxy
	}
	c := &Caddy{Address: address, lease: lease, done: make(chan struct{})}
	go func() { _ = cmd.Wait(); close(c.done) }()
	init := launch{Binary: s.binary, Pin: s.pin, Address: address, Gate: gateSocket, Origin: s.Origin, Secret: s.secret}
	if json.NewEncoder(lease).Encode(init) != nil {
		c.Close()
		return nil, errProxy
	}
	line, err := bufio.NewReader(io.LimitReader(ready, 512)).ReadString('\n')
	if err != nil || !privateSocket(line[:len(line)-1]) || !c.Alive() {
		c.Close()
		return nil, errProxy
	}
	c.Dispatch = line[:len(line)-1]
	return c, nil
}

// RunChild is the daemon's --gateway-child entrypoint. Rebuild the limited
// configuration here. Neither arguments nor the environment carry secrets.
func RunChild() error {
	if len(os.Args) != 2 || os.Args[1] != "--gateway-child" || os.Getenv(childMarker) != "1" {
		return errConfig
	}
	info, err := os.Stdin.Stat()
	if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		return errConfig
	}
	lease := bufio.NewReaderSize(os.Stdin, 16384)
	line, err := lease.ReadSlice('\n')
	if err != nil {
		return errConfig
	}
	var init launch
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	err = dec.Decode(&init)
	clear(line)
	if err != nil || !privateSocket(init.Gate) || len(init.Secret) < 16 || len(init.Secret) > 4096 ||
		!bearer.MatchString(init.Secret) || !pinned(init.Binary, init.Pin) {
		return errConfig
	}
	home, err := os.MkdirTemp("/tmp", "oc-")
	if err != nil {
		return errProxy
	}
	defer os.RemoveAll(home)
	socket := filepath.Join(home, "dispatch.sock")
	config, err := init.config(socket)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(config)
	if err != nil {
		return errProxy
	}
	defer clear(raw)
	child := exec.Command(init.Binary, "run", "--config", "-")
	child.Dir = home
	child.Env = []string{"HOME=" + home}
	child.Stdin = bytes.NewReader(raw)
	if child.Start() != nil {
		return errProxy
	}
	stopped := make(chan struct{})
	go func() { _ = child.Wait(); close(stopped) }()
	defer func() { _ = child.Process.Kill(); <-stopped }()
	closed := make(chan struct{})
	go func() { _, _ = lease.ReadByte(); close(closed) }()
	port := netip.MustParseAddrPort(init.Address).Port()
	client := "127.0.0.1:" + strconv.Itoa(int(port))
	timer := time.NewTimer(8 * time.Second)
	defer timer.Stop()
	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()
	for {
		select {
		case <-closed:
			return nil
		case <-stopped:
			return errProxy
		case <-timer.C:
			return errProxy
		case <-poll.C:
			if !privateSocket(socket) || !reachable("unix", socket) || !reachable("tcp4", client) {
				continue
			}
			st, err := os.Stat(socket)
			if err != nil || st.Mode().Perm() != 0600 {
				return errProxy
			}
			if _, err = os.Stdout.WriteString(socket + "\n"); err != nil {
				return errProxy
			}
			select {
			case <-closed:
				return nil
			case <-stopped:
				return errProxy
			}
		}
	}
}

func reachable(network, address string) bool {
	c, err := net.DialTimeout(network, address, 100*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}
