package evidence

import (
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/private"
)

// Draft produces a private artifact only. A reviewed handoff is a separate
// operation. Ciphertext is never an acceptance or proof of delivery.
func (j Job) Draft(id, recipient string) (any, error) {
	keys, names, err := private.ParseRecipients(recipient)
	if err != nil || len(keys) != 1 || names[0] != recipient {
		return nil, Denied
	}
	packet := map[string]any{"schema": "office.handoff/v1", "draft_only": true, "scope": j.Pin, "reserved": id, "request": j.Request}
	digest, err := jcs.Hash(packet)
	if err != nil {
		return nil, Denied
	}
	sealed, err := private.Seal(packet, keys)
	if err != nil || j.Current(id) != nil {
		return nil, Denied
	}
	return map[string]any{"status": "draft", "sha256": digest, "ciphertext": string(sealed)}, nil
}

// Letter signatures bind a role to the exact case, previous letter, timestamp,
// and a digest of retained evidence. Returned heads do not establish completeness.
type Letter struct {
	Kind      string `json:"kind"`
	At        int64  `json:"at"`
	Record    string `json:"record"`
	Signature string `json:"signature"`
}

func (o *Office) Advance(domain, head, role string, previous int64, l Letter) (string, error) {
	if l.At < previous || l.At > o.Clock().Unix() || !Digest(l.Record) || !Digest(head) {
		return "", Denied
	}
	statement := map[string]any{"scope": o.Pin, "previous": head, "role": role, "kind": l.Kind, "at": l.At, "record": l.Record}
	if o.Verify(role, domain, statement, l.Signature) != nil {
		return "", Denied
	}
	return jcs.Hash(statement)
}
