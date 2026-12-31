package records

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/correspondence"
	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/private"
)

const resend = "https://api.resend.com/emails"
const reader = "RECORDS_RESEND_READ"
const sender = "RECORDS_RESEND_SEND"

var uuid = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

type mailbox struct {
	Support, Accounts, Notices, Recipient string
	Downloads                             []string
}
type link struct {
	URL    string    `json:"download_url"`
	Expiry time.Time `json:"expires_at"`
}
type envelope struct {
	ID, From, Subject, Text string
	To, Cc, Bcc             []string
	ReplyTo                 []string `json:"reply_to"`
	MessageID               string   `json:"message_id"`
	Headers                 map[string]string
	Raw                     link
	Attachments             []struct {
		ID   string
		Size int
		Type string `json:"content_type"`
	}
}

func (r records) mail(j e.Job) (any, error) {
	var box mailbox
	if e.Decode(j.Routes["mail"], &box) != nil || !correspondence.Address(box.Support) || !correspondence.Address(box.Notices) || !correspondence.Address(box.Accounts) ||
		box.Support == box.Accounts || box.Notices == box.Accounts || box.Notices == box.Support {
		return nil, e.Denied
	}
	assigned := func(to string) bool { return to == box.Support || to == box.Accounts || to == box.Notices }
	switch j.Op {
	case "inbox":
		var q struct{ To, After string }
		if e.Decode(j.Body, &q) != nil || !assigned(q.To) || q.After != "" && !uuid.MatchString(q.After) {
			return nil, e.Denied
		}
		query := url.Values{"limit": {"50"}, "to": {q.To}}
		if q.After != "" {
			query.Set("after", q.After)
		}
		var page struct {
			Data []envelope
			More *bool `json:"has_more"`
		}
		if r.api(j.Context, "GET", resend+"/receiving?"+query.Encode(), reader, "", nil, &page) != nil || page.More == nil || page.Data == nil || len(page.Data) > 50 || len(page.Data) == 0 && *page.More {
			return nil, e.Uncertain
		}
		ids := []string{}
		seen := map[string]bool{}
		for _, m := range page.Data {
			if seen[m.ID] || !uuid.MatchString(m.ID) || len(m.To) != 1 || m.To[0] != q.To {
				return nil, e.Uncertain
			}
			seen[m.ID] = true
			ids = append(ids, m.ID)
		}
		return object{"ids": ids, "more": *page.More}, nil
	case "delivery":
		if !uuid.MatchString(j.ID) {
			return nil, e.Denied
		}
		var v struct {
			ID, From string
			Event    string `json:"last_event"`
		}
		if r.api(j.Context, "GET", resend+"/"+j.ID, reader, "", nil, &v) != nil || v.ID != j.ID || v.From != box.Support || !e.ID(v.Event) {
			return nil, e.Uncertain
		}
		return object{"id": v.ID, "event": v.Event}, nil
	case "receive":
		if !uuid.MatchString(j.ID) {
			return nil, e.Denied
		}
		var m envelope
		var source object
		path := resend + "/receiving/" + j.ID
		if r.api(j.Context, "GET", path, reader, "", nil, &source) != nil {
			return nil, e.Uncertain
		}
		data, err := json.Marshal(source)
		if err != nil || json.Unmarshal(data, &m) != nil || m.ID != j.ID || len(m.To) != 1 || !assigned(m.To[0]) || len(m.Attachments) > 12 {
			return nil, e.Denied
		}
		original, err := r.download(j, box, m.Raw, 16<<20)
		if err != nil {
			return nil, err
		}
		delete(source, "raw")
		scans := map[string][]byte{}
		room := 32 << 20
		for _, a := range m.Attachments {
			if !uuid.MatchString(a.ID) || a.Size < 1 || a.Size > room || scans[a.ID] != nil {
				return nil, e.Denied
			}
			var ref link
			if r.api(j.Context, "GET", path+"/attachments/"+a.ID, reader, "", nil, &ref) != nil {
				return nil, e.Uncertain
			}
			scan, err := r.download(j, box, ref, int64(a.Size))
			if err != nil || len(scan) != a.Size || http.DetectContentType(scan) != a.Type ||
				(a.Type != "application/pdf" && a.Type != "image/jpeg" && a.Type != "image/png") {
				return nil, e.Uncertain
			}
			scans[a.ID] = scan
			room -= len(scan)
		}
		keys, names, err := private.ParseRecipients(box.Recipient)
		if err != nil || len(keys) != 1 || names[0] != box.Recipient {
			return nil, e.Denied
		}
		packet := object{"scope": j.Pin, "received": source, "original": original, "scans": scans}
		hash, err := jcs.Hash(packet)
		if err != nil {
			return nil, e.Denied
		}
		sealed, err := private.Seal(packet, keys)
		if err != nil || !j.Available() {
			return nil, e.Denied
		}
		return object{"sha256": hash, "ciphertext": string(sealed), "notices": m.To[0] == box.Notices, "protected": m.To[0] != box.Support}, nil
	}
	if j.Company != "spirit" || r.get(sender) == "" || r.get(sender) == r.get(reader) {
		return nil, e.Denied
	}
	cap, roles := "5.2", []string{"assignment", "disclosure"}
	var message object
	var logical string
	var before = func() bool { return true }
	if j.Op == "reply" {
		var q struct {
			Context           correspondence.ReplyContext
			Case              correspondence.Case
			Brief, Draft      object
			Archive, Reviewed string
		}
		if e.Decode(j.Body, &q) != nil || !e.Digest(q.Archive) || q.Context.Account != j.Account || q.Context.Support != box.Support {
			return nil, e.Denied
		}
		preview, err := correspondence.PreviewReply(q.Context, q.Case, q.Brief, q.Draft, j.Clock())
		if err != nil || !preview.Matches(q.Reviewed) {
			return nil, e.Denied
		}
		if !uuid.MatchString(q.Case.Reference) || assigned(q.Case.Sender) || !e.ID(q.Context.Holder) {
			return nil, e.Denied
		}
		// Assignment and disclosure sign the case. For an individual answer
		// require the holder as well. Resolve the thread from the receiving
		// account again after reservation, before giving the sender a message.
		if q.Draft != nil {
			roles = append(roles, "holder_"+q.Context.Holder)
		}
		before = func() bool {
			var m envelope
			if r.api(j.Context, "GET", resend+"/receiving/"+q.Case.Reference, reader, "", nil, &m) != nil || m.ID != q.Case.Reference ||
				m.From != q.Case.Sender || m.MessageID != q.Case.MessageID || len(m.To) != 1 || m.To[0] != box.Support ||
				len(m.Cc)+len(m.Bcc)+len(m.ReplyTo)+len(m.Attachments) > 0 || m.Headers == nil || e.SHA([]byte(m.Text)) != q.Case.BodySHA256 {
				return false
			}
			for name := range m.Headers {
				switch strings.ToLower(name) {
				case "reply-to", "resent-from", "list-id", "auto-submitted":
					return false
				}
			}
			if correspondence.Plain(strings.ReplaceAll(m.Text, "\r\n", "\n"), false) != nil {
				return false
			}
			checked, err := correspondence.PreviewReply(q.Context, q.Case, q.Brief, q.Draft, j.Clock())
			return err == nil && checked.Matches(q.Reviewed)
		}
		logical, message = preview.Logical, preview.Message
	} else {
		var q struct{ Order, Recipient, Event, Receipt string }
		if e.Decode(j.Body, &q) != nil || !e.Digest(q.Receipt) || !e.ID(q.Order) || !correspondence.Address(q.Recipient) || assigned(q.Recipient) {
			return nil, e.Denied
		}
		text := map[string]string{"shipped": "Your order has shipped.", "exception": "Your shipment needs attention. Please reply with your order reference."}[q.Event]
		if text == "" {
			return nil, e.Denied
		}
		logical, _ = jcs.Hash([]string{j.Company, j.Account, q.Order, q.Event})
		message = object{"from": box.Support, "to": []string{q.Recipient}, "subject": "Spirit order " + q.Order, "text": text}
		cap, roles = "2.7", []string{"orders", "fulfillment"}
	}
	if logical != j.ID {
		return nil, e.Denied
	}
	return j.Do(cap, j.Op, "", 0, roles, func(id string) (any, error) {
		if !before() || j.Current(id) != nil {
			return nil, e.Denied
		}
		var sent struct{ ID string }
		if r.api(j.Context, "POST", resend, sender, id, message, &sent) != nil || !uuid.MatchString(sent.ID) {
			return nil, e.Uncertain
		}
		return object{"accepted": sent.ID, "thread_sha256": logical}, nil
	})
}

func (r records) download(j e.Job, box mailbox, ref link, cap int64) ([]byte, error) {
	u, err := url.Parse(ref.URL)
	if err == nil && u.Scheme == "https" && u.User == nil && u.Fragment == "" && u.RawQuery != "" && j.Clock().Before(ref.Expiry) {
		for _, host := range box.Downloads {
			if u.Host == host && (strings.HasSuffix(host, ".resend.com") || strings.HasSuffix(host, ".resend.app") || strings.HasSuffix(host, ".cloudfront.net")) {
				req, err := http.NewRequestWithContext(j.Context, "GET", ref.URL, nil)
				if err != nil {
					break
				}
				b, err := r.fetch(req, cap)
				if err == nil && len(b) > 0 {
					return b, nil
				}
			}
		}
	}
	return nil, e.Uncertain
}
