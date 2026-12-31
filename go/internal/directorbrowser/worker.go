package directorbrowser

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
)

// Wire format of the existing isolated worker. Each direction contains one
// bounded JSON document. Closing the write half terminates the request.
const maxFrame = 32 << 10

type Ticket struct {
	GrantSHA256  string `json:"grant_sha256"`
	DecisionSeq  int    `json:"decision_seq"`
	IntentSHA256 string `json:"intent_sha256"`
	Page         string `json:"page"`
	Nonce        string `json:"nonce"`
	RequestedAt  int64  `json:"requested_at"`
}

type Request struct {
	Ticket     Ticket              `json:"ticket"`
	Signatures []signing.Signature `json:"signatures"`
}

type Visible struct {
	Title string `json:"title"`
	Text  string `json:"text"`
}

type Observation struct {
	TicketSHA256            string  `json:"ticket_sha256"`
	ObservedAt              int64   `json:"observed_at"`
	HTMLSHA256              string  `json:"html_sha256,omitempty"`
	EncryptedEvidenceSHA256 string  `json:"encrypted_evidence_sha256,omitempty"`
	Visible                 Visible `json:"visible"`
}

type Reply struct {
	Observation Observation `json:"observation"`
	Signature   string      `json:"signature"`
}

func (r Request) matches(read Read) bool {
	t, now := r.Ticket, time.Now().Unix()
	if t.DecisionSeq != read.Decision.Seq || t.IntentSHA256 != read.Intent.SHA256 ||
		t.GrantSHA256 != read.GrantSHA256 || t.Page != read.Page || !digest(t.Nonce) ||
		t.RequestedAt > now || t.RequestedAt < now-30 || len(r.Signatures) != 2 {
		return false
	}
	for i, alg := range []string{signing.Ed25519, signing.SLHDSA} {
		s := r.Signatures[i]
		if s.Alg != alg || s.PublicKey == "" || s.Sig == "" {
			return false
		}
	}
	return true
}

func privateSocket(path string) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false
	}
	dir, err := os.Lstat(filepath.Dir(path))
	if err != nil || !dir.IsDir() || dir.Mode().Perm()&0077 != 0 {
		return false
	}
	s, err := os.Lstat(path)
	return err == nil && s.Mode()&os.ModeSocket != 0 && s.Mode().Perm()&0077 == 0
}

func exchange(ctx context.Context, read Read, d Dispatch) (Reply, error) {
	if !d.Request.matches(read) || !privateSocket(d.Socket) {
		return Reply{}, unavailable
	}
	wire, err := json.Marshal(d.Request)
	if err != nil || len(wire) > maxFrame {
		return Reply{}, unavailable
	}
	dial := net.Dialer{Timeout: 3 * time.Second}
	conn, err := dial.DialContext(ctx, "unix", d.Socket)
	if err != nil {
		return Reply{}, unavailable
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if conn.SetWriteDeadline(time.Now().Add(3*time.Second)) != nil {
		return Reply{}, unavailable
	}
	n, err := conn.Write(wire)
	if err != nil || n != len(wire) || conn.(*net.UnixConn).CloseWrite() != nil {
		return Reply{}, unavailable
	}
	if conn.SetReadDeadline(time.Now().Add(30*time.Second)) != nil {
		return Reply{}, unavailable
	}
	raw, err := io.ReadAll(io.LimitReader(conn, maxFrame+1))
	if err != nil || len(raw) > maxFrame {
		return Reply{}, unavailable
	}
	return decodeReply(raw, d.Request.Ticket)
}

func decodeReply(raw []byte, t Ticket) (Reply, error) {
	if len(raw) == 0 || len(raw) > maxFrame || !utf8.Valid(raw) {
		return Reply{}, unavailable
	}
	want, err := jcs.Canonicalize(raw)
	var reply Reply
	if err != nil || json.Unmarshal(raw, &reply) != nil {
		return Reply{}, unavailable
	}
	got, err := jcs.Marshal(reply)
	if err != nil || !bytes.Equal(want, got) || reply.Signature == "" {
		return Reply{}, unavailable
	}
	hash, err := jcs.Hash(t)
	o := reply.Observation
	if err != nil || o.TicketSHA256 != hash || o.ObservedAt < t.RequestedAt || o.ObservedAt > time.Now().Unix() ||
		strings.TrimSpace(o.Visible.Text) == "" {
		return Reply{}, unavailable
	}
	return reply, nil
}
