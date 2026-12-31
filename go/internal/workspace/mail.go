package workspace

import (
	"net/mail"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// A distinct receiving key redeems one assigned challenge. No inbox search,
// recovery link, forwarding, HTML parsing or guessed authentication results.
type challenge struct {
	Token    string `json:"token_ref"`
	Message  string `json:"receiving_id"`
	Sender   string `json:"sender"`
	Subject  string `json:"subject"`
	Template string `json:"template"`
	Sealed   string `json:"sealed_challenge"`
}

var uuid = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
var loginToken = regexp.MustCompile("^[A-Za-z0-9_-]{16,256}$")
var code = regexp.MustCompile("^[0-9]{6,8}$")

func (c challenge) valid() bool {
	a, e := mail.ParseAddress(c.Sender)
	return e == nil && a.Address == c.Sender && uuid.MatchString(c.Message) && c.Subject != "" && len(c.Template) <= 1024 && strings.Count(c.Template, "{credential}") == 1 && strings.Contains(c.Template, "{challenge}") && strings.Contains(c.Template, "{account}") && c.Sealed != ""
}
func (v vendor) loginCredential() (string, error) {
	c := v.Mail
	sent, id, _ := strings.Cut(v.open("challenge", c.Sealed), "/")
	issued, e := strconv.ParseInt(sent, 10, 64)
	a, err := mail.ParseAddress(v.User)
	if e != nil || err != nil || a.Address != v.User || !opaque.MatchString(id) {
		return "", uncertain
	}
	m, e := v.json("GET", "https://api.resend.com/emails/receiving/"+c.Message, v.Secrets[c.Token], nil)
	received, err := time.Parse(time.RFC3339, str(m["created_at"]))
	auth, headers := obj(m["authentication"]), obj(m["headers"])
	if e != nil || err != nil || received.Unix() < issued || received.After(time.Now()) || time.Now().Unix() >= issued+300 || m["id"] != c.Message || m["from"] != c.Sender || fingerprint(m["to"]) != fingerprint([]string{v.User}) || m["subject"] != c.Subject || auth["dkim"] != "pass" || auth["dmarc"] != "pass" || headers == nil {
		return "", uncertain
	}
	for key := range headers {
		switch strings.ToLower(key) {
		case "resent-from", "resent-to", "list-id":
			return "", uncertain
		}
	}
	for _, field := range []string{"cc", "bcc", "attachments", "reply_to", "received_for"} {
		value := m[field]
		if value == nil || array(value) != nil && len(array(value)) == 0 {
			continue
		}
		if field == "reply_to" && fingerprint(value) == fingerprint([]string{c.Sender}) || field == "received_for" && fingerprint(value) == fingerprint([]string{v.User}) {
			continue
		}
		return "", uncertain
	}
	text := strings.NewReplacer("{account}", v.User, "{challenge}", id).Replace(c.Template)
	before, after, _ := strings.Cut(text, "{credential}")
	value, ok := strings.CutPrefix(str(m["text"]), before)
	value, ok2 := strings.CutSuffix(value, after)
	if !ok || !ok2 {
		return "", uncertain
	}
	if v.Operation == "login-code" && code.MatchString(value) {
		return value, nil
	}
	token, ok := strings.CutPrefix(value, v.siteHTTP.base()+v.Submit+"?token=")
	if v.Operation == "login-link" && ok && loginToken.MatchString(token) {
		return token, nil
	}
	return "", uncertain
}
