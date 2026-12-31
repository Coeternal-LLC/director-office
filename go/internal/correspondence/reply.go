package correspondence

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

// Case is the minimum projection of an already reviewed archive index.
// Authentication, selection of a current case and protection of the archive
// are upstream responsibilities. None of these addresses go to a model.
type Case struct {
	Reference, Sender, MessageID, Topic, BodySHA256 string
	OriginalText                                    string // private, required for an individual preview
}

// ReplyContext contains fields selected by the custodian from current
// evidence, not fields taken from a draft. BriefRef is the latest issued
// brief receipt for an individual reply. A fixed template has no such receipt.
type ReplyContext struct {
	Principal, Account, Support                string
	Holder, Task, Recipient, CaseRef, Template string
	BriefRef, OrderID, EvidenceID              string
}

// Preview is private. MessageSHA256 covers the entire exact payload, while
// Logical identifies the original sender and thread across duplicate events.
// No reservation or delivery is authorized by either digest.
type Preview struct {
	Message                map[string]any
	MessageSHA256, Logical string
}

var (
	errReply    = errors.New("invalid reply context or thread")
	domainLabel = regexp.MustCompile("^[a-zA-Z0-9-]{1,63}$")
	localPart   = regexp.MustCompile("^[a-zA-Z0-9._+-]{1,64}$")
	threadPart  = regexp.MustCompile("^[a-zA-Z0-9_.+=-]{1,200}$")
)

func domain(host string) bool {
	if len(host) > 253 || !strings.Contains(host, ".") {
		return false
	}
	for _, part := range strings.Split(host, ".") {
		if !domainLabel.MatchString(part) || strings.HasPrefix(part, "-") || strings.HasSuffix(part, "-") {
			return false
		}
	}
	return true
}
func Address(s string) bool {
	user, host, _ := strings.Cut(s, "@")
	return len(s) <= 254 && localPart.MatchString(user) && !strings.HasPrefix(user, ".") && !strings.HasSuffix(user, ".") &&
		!strings.Contains(user, "..") && domain(host)
}
func threadID(s string) bool {
	if !strings.HasPrefix(s, "<") || !strings.HasSuffix(s, ">") {
		return false
	}
	user, host, _ := strings.Cut(s[1:len(s)-1], "@")
	return threadPart.MatchString(user) && domain(host)
}

// ReviewedText checks the archived bytes before normalizing CRLF. A
// custodian compares the result with the text in the holder's brief.
func (c Case) ReviewedText(original string) (string, error) {
	hash := sha256.Sum256([]byte(original))
	if c.BodySHA256 != hex.EncodeToString(hash[:]) {
		return "", errReply
	}
	text := strings.ReplaceAll(original, "\r\n", "\n")
	if err := Plain(text, false); err != nil {
		return "", err
	}
	return text, nil
}

func fixedReply(template, topic string) (string, string, error) {
	switch {
	case template == "order_help" && topic == "order":
		return "Re: Order question", "Thanks for contacting Spirit. Please reply with your order reference and the item you have a question about. Leave out payment details and sign-in codes.", nil
	case template == "return_help" && topic == "return":
		return "Re: Return request", "Spirit received your return question. Please send your order reference, the item and the reason for the request. A return or refund still requires review.", nil
	case template == "vendor_reply" && topic == "vendor":
		return "Re: Supplier inquiry", "Spirit received your inquiry. Please send the product reference, price and applicable terms for review. This request for information does not place an order.", nil
	default:
		return "", "", errReply
	}
}

// PreviewReply is the reply branch of the private outbox preview. It takes
// no customer-supplied subject or destination. Fulfillment notices require
// separate signed evidence and cannot be built here.
func PreviewReply(ctx ReplyContext, c Case, brief, draft map[string]any, now time.Time) (*Preview, error) {
	if ctx.Principal != "Spirit" || !slug.MatchString(ctx.Account) || !Address(ctx.Support) ||
		!slug.MatchString(ctx.Holder) || !slug.MatchString(ctx.Task) || ctx.CaseRef == "" || ctx.CaseRef != c.Reference ||
		ctx.OrderID != "" || ctx.EvidenceID != "" || ctx.Recipient != c.Sender || !Address(c.Sender) ||
		strings.EqualFold(ctx.Support, c.Sender) || !threadID(c.MessageID) {
		return nil, errReply
	}
	var subject, text string
	if ctx.Template == "individual_reply" {
		if ctx.BriefRef == "" || brief["brief"] != ctx.BriefRef || brief["holder"] != ctx.Holder ||
			brief["task"] != ctx.Task || brief["case"] != ctx.CaseRef || brief["topic"] != c.Topic || c.BodySHA256 == "" {
			return nil, errReply
		}
		normalized, err := c.ReviewedText(c.OriginalText)
		if err != nil || normalized != brief["untrusted_text"] {
			return nil, errReply
		}
		if err := CheckDraft(brief, draft, now); err != nil {
			return nil, err
		}
		subject, text = "Re: Your question for Spirit", str(draft["text"])
	} else {
		if brief != nil || draft != nil || ctx.BriefRef != "" {
			return nil, errReply
		}
		var err error
		subject, text, err = fixedReply(ctx.Template, c.Topic)
		if err != nil {
			return nil, err
		}
	}
	msg := map[string]any{"from": ctx.Support, "to": []any{c.Sender}, "subject": subject, "text": text, "headers": map[string]any{"In-Reply-To": c.MessageID}}
	digest, err := jcs.Hash(msg)
	if err != nil {
		return nil, errReply
	}
	logical, err := jcs.Hash([]any{ctx.Principal, ctx.Account, []any{"reply", c.Sender, c.MessageID}})
	if err != nil {
		return nil, errReply
	}
	return &Preview{Message: msg, MessageSHA256: digest, Logical: logical}, nil
}

// Matches recomputes the hash to detect even post-preview changes in a
// mutable map. The digest must come independently from the exact review.
func (p *Preview) Matches(reviewedSHA256 string) bool {
	if p == nil || reviewedSHA256 == "" || p.MessageSHA256 != reviewedSHA256 {
		return false
	}
	current, err := jcs.Hash(p.Message)
	return err == nil && current == reviewedSHA256
}
