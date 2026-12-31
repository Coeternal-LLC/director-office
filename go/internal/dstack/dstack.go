// Package dstack is a minimal client for the dstack guest agent's v1 API (dstack.guest.v1),
// served over the CVM's Unix socket at /v1/<Method> as JSON over HTTP. It replaces the
// dstack-sdk Python package; the office uses three calls.
//
// Byte fields are lowercase hex on the wire and are kept as hex strings here.
package dstack

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"
)

const DefaultSocket = "/var/run/dstack.sock"

type Client struct {
	Socket string
	http   *http.Client
}

func New(socket string) *Client {
	return &Client{Socket: socket, http: &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{IdleConnTimeout: 15 * time.Second, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		}},
	}}
}

// Available reports whether the guest agent socket exists, i.e. whether this runs in a dstack CVM.
func (c *Client) Available() bool {
	_, err := os.Stat(c.Socket)
	return err == nil
}

func (c *Client) call(method string, req, resp any) error {
	body, err := json.Marshal(req)
	if err != nil {
		return err
	}
	r, err := c.http.Post("http://localhost/v1/"+method, "application/json", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("dstack %s: %w", method, err)
	}
	defer r.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.Body, 16<<20))
	if err != nil {
		return fmt.Errorf("dstack %s: %w", method, err)
	}
	if r.StatusCode != http.StatusOK {
		return fmt.Errorf("dstack %s: HTTP %d", method, r.StatusCode)
	}
	if err := json.Unmarshal(raw, resp); err != nil {
		return fmt.Errorf("dstack %s: %w", method, err)
	}
	return nil
}

// GetKey derives a key from (domain, algorithm). The key depends on the app's identity (its
// on-chain app contract) and the domain, so it survives redeploys and no person holds it.
// algorithm is "ed25519" or "secp256k1"; the key is 32 bytes either way.
func (c *Client) GetKey(domain, algorithm string) ([]byte, error) {
	var out struct {
		Key string `json:"key"`
	}
	if err := c.call("GetKey", map[string]any{"domain": domain, "algorithm": algorithm}, &out); err != nil {
		return nil, err
	}
	key, err := hex.DecodeString(out.Key)
	if err != nil {
		return nil, fmt.Errorf("dstack GetKey: key is not hex: %w", err)
	}
	if len(key) < 32 {
		return nil, fmt.Errorf("dstack GetKey: key is %d bytes", len(key))
	}
	return key[:32], nil
}

// Info returns the app's identity fields as the agent sends them (hex strings and text).
func (c *Client) Info() (map[string]any, error) {
	var out map[string]any
	err := c.call("Info", map[string]any{}, &out)
	return out, err
}

// Attest returns a versioned dstack attestation (TDX quote plus event log) over reportData,
// hex encoded. reportData is at most 64 bytes.
func (c *Client) Attest(reportData []byte) (string, error) {
	if len(reportData) == 0 || len(reportData) > 64 {
		return "", fmt.Errorf("report data must be 1 to 64 bytes")
	}
	var out struct {
		Attestation string `json:"attestation"`
	}
	err := c.call("Attest", map[string]any{"report_data": hex.EncodeToString(reportData),
		"include_boottime_gpu_evidence": false}, &out)
	return out.Attestation, err
}
