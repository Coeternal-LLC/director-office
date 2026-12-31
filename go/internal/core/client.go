// Package core owns the private pipe to the one authority process.
// JSON frames have correlated responses. There is no retry of a write when
// the child exits, even if the caller never received the original response.
package core

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
)

const maxFrame = 32 << 20

var ErrDenied = errors.New("core refused request")
var ErrLost = errors.New("core unavailable, reconcile before retry")

type reply struct {
	V     int
	ID    uint64
	OK    bool
	Value json.RawMessage
}
type Client struct {
	child   *exec.Cmd
	send    sync.Mutex
	in      io.WriteCloser
	mu      sync.Mutex
	next    uint64
	pending map[uint64]chan reply
	done    chan struct{}
	stopped chan struct{}
	once    sync.Once
}
type Config struct {
	Commerce      json.RawMessage `json:"commerce,omitempty"`
	ControlsPath  string          `json:"controls_path,omitempty"`
	Controls      json.RawMessage `json:"controls,omitempty"`
	GatewaySecret string          `json:"gateway_secret,omitempty"`
	Data          string          `json:"data"`
	Charter       string          `json:"charter"`
	Service       map[string]any  `json:"service"`
	SignerSocket  string          `json:"signer_socket,omitempty"`
	Checkpoint    string          `json:"checkpoint,omitempty"`
	Bootstrap     string          `json:"bootstrap,omitempty"`
}

func start() (*Client, error) {
	path := os.Getenv("OFFICE_CORE")
	if path == "" {
		self, e := os.Executable()
		if e != nil {
			return nil, e
		}
		path = filepath.Join(filepath.Dir(self), "office-core")
	}
	if !filepath.IsAbs(path) {
		return nil, errors.New("OFFICE_CORE must be absolute")
	}
	cmd := exec.Command(path)
	cmd.Env = []string{}
	input, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		input.Close()
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	c := &Client{child: cmd, in: input, pending: make(map[uint64]chan reply), done: make(chan struct{}), stopped: make(chan struct{})}
	go c.listen(output)
	return c, nil
}

// Calendar is a read-only request. This child has no journal, signer, service
// settings or access to the live gateway. It exits after its single response.
func Calendar(seed any, day string, rows []entry.Entry) (map[string]any, error) {
	c, err := start()
	if err != nil {
		return nil, err
	}
	defer c.Close()
	var result map[string]any
	if err := c.Call("calendar", map[string]any{"seed": seed, "date": day, "history": rows}, &result); err != nil {
		return nil, err
	}
	return result, nil
}

func Open(config Config) (*Client, []signing.Key, error) {
	c, err := start()
	if err != nil {
		return nil, nil, err
	}
	var keys []signing.Key
	if err = c.Call("open", config, &keys); err != nil {
		c.Close()
		return nil, nil, err
	}
	return c, keys, nil
}
func (c *Client) listen(stream io.Reader) {
	defer close(c.stopped)
	defer c.child.Wait()
	defer c.stop()
	scanner := bufio.NewScanner(stream)
	scanner.Buffer(make([]byte, 65536), maxFrame)
	for scanner.Scan() {
		var r reply
		if json.Unmarshal(scanner.Bytes(), &r) != nil || r.V != 1 {
			return
		}
		c.mu.Lock()
		ch := c.pending[r.ID]
		delete(c.pending, r.ID)
		c.mu.Unlock()
		if ch == nil {
			return
		}
		ch <- r
	}
}
func (c *Client) Alive() bool {
	select {
	case <-c.done:
		return false
	default:
		return true
	}
}
func (c *Client) stop() { c.once.Do(func() { close(c.done); c.in.Close() }) }
func (c *Client) Close() {
	c.stop()
	select {
	case <-c.stopped:
	case <-time.After(3 * time.Second):
		_ = c.child.Process.Kill()
		<-c.stopped
	}
}

// Scan the final marshaled frame, including wrappers added since input
// validation. Leave room below the core parser's limit for journal metadata.
// The input here is valid JSON by construction.
func withinDepth(packet []byte) bool {
	depth, quoted := 0, false
	for i := 0; i < len(packet); i++ {
		switch {
		case quoted && packet[i] == '\\':
			i++
		case packet[i] == '"':
			quoted = !quoted
		case quoted:
			continue
		case packet[i] == '{' || packet[i] == '[':
			depth++
			if depth > 120 {
				return false
			}
		case packet[i] == '}' || packet[i] == ']':
			depth--
		}
	}
	return true
}

func (c *Client) Call(op string, args any, out any) error {
	if !c.Alive() {
		return ErrLost
	}
	ch := make(chan reply, 1)
	c.mu.Lock()
	c.next++
	id := c.next
	c.pending[id] = ch
	c.mu.Unlock()
	defer func() { c.mu.Lock(); delete(c.pending, id); c.mu.Unlock() }()
	packet, err := json.Marshal(map[string]any{"v": 1, "id": id, "op": op, "args": args})
	if err != nil || len(packet) >= maxFrame || !withinDepth(packet) {
		return ErrDenied
	}
	timer := time.AfterFunc(3*time.Minute, func() { c.stop(); _ = c.child.Process.Kill() })
	defer timer.Stop()
	c.send.Lock()
	_, err = c.in.Write(append(packet, '\n'))
	c.send.Unlock()
	if err != nil {
		c.stop()
		return ErrLost
	}
	var r reply
	select {
	case r = <-ch:
	case <-c.done:
		// A one-shot reader may exit immediately after replying. The receive
		// loop delivers a complete correlated frame before reporting EOF.
		select {
		case r = <-ch:
		default:
			return ErrLost
		}
	}
	if !r.OK {
		return ErrDenied
	}
	if out != nil && json.Unmarshal(r.Value, out) != nil {
		c.stop()
		return ErrLost
	}
	return nil
}
func (c *Client) Commit(e entry.Entry) (entry.Entry, error) {
	var saved entry.Entry
	err := c.Call("append", e, &saved)
	return saved, err
}
func (c *Client) Read(from int) ([]entry.Entry, int, error) {
	var result struct {
		Rows   []entry.Entry
		Length int
	}
	err := c.Call("read", map[string]any{"seq": from}, &result)
	return result.Rows, result.Length, err
}

// CalendarTool previews the latest signed manager intent. The writer checks
// it again at append. Go never submits its own calendar state or date.
func (c *Client) CalendarTool(intent string) (map[string]any, error) {
	var result map[string]any
	err := c.Call("calendar_tool", map[string]any{"intent_sha256": intent}, &result)
	return result, err
}
