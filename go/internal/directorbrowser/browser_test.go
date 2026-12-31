package directorbrowser

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
)

const (
	readNS   = "coeternal-director-browser-ticket-v1"
	reportNS = "coeternal-director-browser-observation-v1"
)

var (
	decisionID = strings.Repeat("a", 64)
	intentID   = strings.Repeat("b", 64)
	grantID    = strings.Repeat("c", 64)
	htmlID     = strings.Repeat("d", 64)
	approved   = Visible{Title: "Reviewed fixture", Text: "An approved public line."}
	denied     = errors.New("test-only private refusal")
)

func decision() entry.Entry {
	return entry.Entry{"seq": 4.0, "entry_sha256": decisionID, "kind": "intent", "operation": "decide", "role": "director", "outcome": "pending",
		"input": entry.Entry{"caller": "reviewer", "request": entry.Entry{"question": "private question"}}}
}
func logged() entry.Entry {
	return entry.Entry{"seq": 5.0, "entry_sha256": intentID, "kind": "intent", "operation": "read", "role": "director", "outcome": "pending",
		"system": "office", "via": "", "action": "director tool: " + Name,
		"input": entry.Entry{"tool": Name, "decision_seq": 4.0, "arguments_text": `{"page":"guide"}`}}
}

// Only the test fixture has signing keys. One reservation remains consumed
// even if the worker hangs up, a halt arrives, or its answer is invalid.
type backend struct {
	office                               *signing.Signer
	observer                             ed25519.PrivateKey
	socket                               string
	offers, dispatches, finishes         int
	pages                                []string
	used, halted, noReply, haltAfterRead bool
}

func (b *backend) Offer(_ context.Context, d Reference) (Grant, error) {
	b.offers++
	if d != (Reference{4, decisionID}) {
		return Grant{}, denied
	}
	return Grant{grantID, b.pages}, nil
}
func (b *backend) Dispatch(_ context.Context, r Read) (Dispatch, error) {
	b.dispatches++
	if b.used || b.halted || r.Decision != (Reference{4, decisionID}) || r.Intent != (Reference{5, intentID}) ||
		r.GrantSHA256 != grantID || r.Page != "guide" {
		return Dispatch{}, denied
	}
	b.used = true
	t := Ticket{GrantSHA256: grantID, DecisionSeq: 4, IntentSHA256: intentID, Page: r.Page, Nonce: strings.Repeat("e", 64), RequestedAt: time.Now().Unix()}
	d, _ := jcs.Hash(t)
	sigs, err := b.office.SignNS(readNS, d)
	return Dispatch{b.socket, Request{t, sigs}}, err
}
func (b *backend) Finish(_ context.Context, r Read, t Ticket, reply *Reply) (Disclosure, error) {
	b.finishes++
	if b.haltAfterRead {
		b.halted = true
	}
	b.noReply = reply == nil
	if b.halted || reply == nil || reply.Observation.Visible != approved || reply.Observation.HTMLSHA256 != htmlID {
		return Disclosure{}, denied
	}
	obs, _ := jcs.Marshal(reply.Observation)
	if signing.SSHVerify(b.observer.Public().(ed25519.PublicKey), reportNS, obs, reply.Signature) != nil {
		return Disclosure{}, denied
	}
	return Disclosure{PublicPage, "https://public.example/guide"}, nil
}
func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newBackend(t *testing.T) *backend {
	t.Helper()
	slh, err := signing.NewSLHKey()
	must(t, err)
	signer, err := signing.NewSigner(bytes.Repeat([]byte{33}, 32), slh)
	must(t, err)
	_, key, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	return &backend{office: signer, observer: key, pages: []string{"guide"}}
}

func fakeWorker(t *testing.T, b *backend, mode string) *atomic.Int32 {
	t.Helper()
	// A short private name also fits the macOS Unix socket limit.
	dir, err := os.MkdirTemp("/tmp", "db-test-")
	must(t, err)
	b.socket = filepath.Join(dir, "socket")
	l, err := net.Listen("unix", b.socket)
	must(t, err)
	must(t, os.Chmod(b.socket, 0600))
	count := new(atomic.Int32)
	done := make(chan struct{})
	t.Cleanup(func() { l.Close(); <-done; os.Remove(dir) })
	keys := b.office.PublicKeys()
	go func() {
		defer close(done)
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		count.Add(1)
		raw, err := io.ReadAll(io.LimitReader(c, maxFrame+1))
		var req Request
		if err != nil || len(raw) > maxFrame || json.Unmarshal(raw, &req) != nil || len(req.Signatures) != 2 ||
			bytes.Contains(raw, []byte("private question")) || bytes.Contains(raw, []byte("reviewer")) ||
			bytes.Contains(raw, []byte("cookie")) || bytes.Contains(raw, []byte("https://")) {
			t.Error("unexpected request")
			return
		}
		expected, _ := jcs.Marshal(req)
		canonical, err := jcs.Canonicalize(raw)
		if err != nil || !bytes.Equal(canonical, expected) {
			t.Error("unknown fields on socket")
			return
		}
		digest, _ := jcs.Hash(req.Ticket)
		for i, s := range req.Signatures {
			if s.PublicKey != keys[i].PublicKey || signing.VerifyNS(s, readNS, digest) != nil {
				t.Error("invalid Office signatures")
				return
			}
		}
		obs := Observation{TicketSHA256: digest, ObservedAt: time.Now().Unix(), HTMLSHA256: htmlID, Visible: approved}
		switch mode {
		case "lost":
			return
		case "wrong-ticket":
			obs.TicketSHA256 = grantID
		case "changed":
			obs.Visible.Text = "unreviewed replacement"
		case "large":
			c.Write(bytes.Repeat([]byte{'x'}, maxFrame+1))
			return
		}
		payload, _ := jcs.Marshal(obs)
		sig := signing.SSHSign(b.observer, reportNS, payload)
		if mode == "bad-signature" {
			sig = "invalid"
		}
		raw, _ = json.Marshal(Reply{obs, sig})
		if mode == "extra" {
			raw = append(raw[:len(raw)-1], []byte(`,"cookie":"private"}`)...)
		}
		c.Write(raw)
	}()
	return count
}

func TestSignedWorkerExchange(t *testing.T) {
	for _, mode := range []string{"approved", "lost", "wrong-ticket", "changed", "large", "bad-signature", "extra", "withdrawn"} {
		t.Run(mode, func(t *testing.T) {
			b := newBackend(t)
			b.haltAfterRead = mode == "withdrawn"
			count := fakeWorker(t, b, mode)
			tool, err := Offer(t.Context(), b, decision())
			must(t, err)
			got, err := tool.Run(t.Context(), logged())
			if mode == "approved" {
				must(t, err)
				if got.Source != PublicPage || got.URL != "https://public.example/guide" || got.Observation.Visible != approved ||
					got.Page != "guide" || got.Ticket.IntentSHA256 != intentID || got.GrantSHA256 != grantID {
					t.Fatal("missing approved public evidence")
				}
			} else if err != unavailable || got != (Evidence{}) {
				t.Fatal("unsafe result or leaked diagnostic")
			}
			if _, err := tool.Run(t.Context(), logged()); err == nil || count.Load() != 1 || b.finishes != 1 || !b.used {
				t.Fatal("repeated or unrecorded worker operation")
			}
			if mode == "lost" && !b.noReply {
				t.Fatal("lost reply not reported")
			}
		})
	}
}

func TestExcludeManagerPublicChatAndSessionArguments(t *testing.T) {
	b := &backend{pages: []string{"guide"}}
	for _, mutate := range []func(entry.Entry){
		func(e entry.Entry) { e["role"] = "manager" },
		func(e entry.Entry) { e["operation"] = "share" },
		func(e entry.Entry) { e["input"].(entry.Entry)["caller"] = "public" },
		func(e entry.Entry) { e["kind"] = "result" },
	} {
		d := decision()
		mutate(d)
		if tool, err := Offer(t.Context(), b, d); tool != nil || err == nil {
			t.Fatal("ineligible channel received browser tool")
		}
	}
	if b.offers != 0 {
		t.Fatal("invalid channel reached core")
	}
	tool, err := Offer(t.Context(), b, decision())
	must(t, err)
	s := tool.Spec()
	if s.Name != Name || s.Operation != "read" || len(s.Params) != 1 || !slices.Equal(s.Required, []string{"page"}) ||
		!slices.Equal(s.Params["page"].(map[string]any)["enum"].([]string), []string{"guide"}) {
		t.Fatal("wrong model schema")
	}
	s.Params["page"].(map[string]any)["enum"].([]string)[0] = "other"
	for _, args := range []string{
		`{"page":"other"}`, `{"page":"guide","page":"guide"}`, `{"page":"https://other.test"}`,
		`{"page":"guide","session":"manager"}`, `{"page":"guide","headers":{}}`, `{"page":"guide","url":"https://other.test"}`,
	} {
		e := logged()
		e["input"].(entry.Entry)["arguments_text"] = args
		if _, err := tool.Run(t.Context(), e); err != unavailable {
			t.Fatal("malformed arguments accepted")
		}
	}
	for _, mutate := range []func(entry.Entry){
		func(e entry.Entry) { e["role"] = "manager" },
		func(e entry.Entry) { e["system"] = "manager session" },
		func(e entry.Entry) { e["via"] = "another toolset" },
		func(e entry.Entry) { e["input"].(entry.Entry)["decision_seq"] = 1.0 },
		func(e entry.Entry) { e["input"].(entry.Entry)["tool"] = "other" },
	} {
		e := logged()
		mutate(e)
		if _, err := tool.Run(t.Context(), e); err != unavailable {
			t.Fatal("misbound call")
		}
	}
	if b.dispatches != 0 {
		t.Fatal("unsafe dispatch")
	}
	b.halted = true
	if _, err := tool.Run(t.Context(), logged()); err != unavailable || b.used {
		t.Fatal("withdrawal ignored")
	}
}

func TestPublicDisclosureContainsNoAccountLocation(t *testing.T) {
	public := Observation{HTMLSHA256: htmlID}
	private := Observation{EncryptedEvidenceSHA256: grantID}
	if !(Disclosure{Source: PublicExcerpt}).matches(private) {
		t.Fatal("approved excerpt shape denied")
	}
	if (Disclosure{Source: PublicPage, URL: "https://public.example/"}).matches(private) ||
		(Disclosure{Source: PublicExcerpt, URL: "https://account.example/"}).matches(private) ||
		(Disclosure{Source: PublicExcerpt}).matches(public) {
		t.Fatal("mixed public and account disclosures")
	}
	for _, u := range []string{"https://operator@website.example/account", "https://example.test/?login=secret",
		"https://website.test/../other", "https://127.0.0.1/", "http://example.test/", "https://example.local/"} {
		if (Disclosure{Source: PublicPage, URL: u}).matches(public) {
			t.Fatal("unsafe source")
		}
	}
}

func TestNoWorkerForUnapprovedTicket(t *testing.T) {
	ticket := Ticket{GrantSHA256: grantID, DecisionSeq: 4, IntentSHA256: intentID, Page: "guide",
		Nonce: htmlID, RequestedAt: time.Now().Unix()}
	read := Read{Decision: Reference{4, decisionID}, Intent: Reference{5, intentID}, GrantSHA256: grantID, Page: "guide"}
	req := Request{Ticket: ticket, Signatures: []signing.Signature{
		{Alg: signing.Ed25519, PublicKey: "public", Sig: "fixture"},
		{Alg: signing.SLHDSA, PublicKey: "public", Sig: "fixture"},
	}}
	if !req.matches(read) {
		t.Fatal("fixture shape")
	}
	for _, change := range []func(*Request){
		func(r *Request) { r.Ticket.Page = "another" },
		func(r *Request) { r.Ticket.DecisionSeq++ },
		func(r *Request) { r.Ticket.IntentSHA256 = decisionID },
		func(r *Request) { r.Ticket.GrantSHA256 = htmlID },
		func(r *Request) { r.Ticket.RequestedAt -= 31 },
		func(r *Request) { r.Signatures = r.Signatures[:1] },
	} {
		copy := req
		change(&copy)
		if copy.matches(read) {
			t.Fatal("bad ticket")
		}
	}
	if privateSocket("relative") || privateSocket(t.TempDir()) {
		t.Fatal("unsafe socket path")
	}
}
