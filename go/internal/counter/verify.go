package counter

import (
	"bytes"
	"crypto/ed25519"

	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
)

// VerifyCopy verifies the buyer's private copy without contacting the
// Office. Supply the expected form digest and independently obtained
// keys. A valid copy attests agreement only, never payment or identity.
func VerifyCopy(copy []byte, pin string, authority, reviewer, writer ed25519.PublicKey) error {
	type obj = map[string]any
	v, err := jcs.Decode(copy)
	doc, _ := v.(obj)
	secret, _ := doc["secret"].(string)
	name, _ := doc["name"].(string)
	contract, _ := doc["contract"].(obj)
	offer, _ := contract["offer"].(obj)
	form, _ := offer["form"].(obj)
	body, _ := contract["body"].(obj)
	if err != nil || len(doc) != 3 || len(contract) != 3 || len(offer) != 4 || len(body) != 4 || !validDigest(pin) || !validDigest(secret) || name == "" ||
		len(authority) != 32 || len(reviewer) != 32 || len(writer) != 32 || bytes.Equal(authority, reviewer) || bytes.Equal(authority, writer) || bytes.Equal(writer, reviewer) {
		return unavailable
	}
	hash, _ := jcs.Hash(form)
	customer, _ := jcs.Hash(obj{"name": name, "secret": secret})
	id, _ := jcs.Hash([]string{pin, secret})
	at, _ := body["accepted_at"].(float64)
	until, _ := form["until"].(float64)
	if form["test_mode"] != true || at <= 0 || at >= until || pin != hash || body["form_sha256"] != pin || body["id"] != id || body["customer_sha256"] != customer ||
		offer["reviewer_key"] != signing.PublicKeyLine(reviewer, "") || form["writer_key"] != signing.PublicKeyLine(writer, "") {
		return unavailable
	}
	verify := func(key ed25519.PublicKey, ns string, payload obj, sig any) bool {
		b, e := jcs.Encode(payload)
		text, _ := sig.(string)
		return e == nil && signing.SSHVerify(key, "coeternal-counter-"+ns+"-v1", b, text) == nil
	}
	if !verify(authority, "offer", form, offer["authority"]) || !verify(reviewer, "review", form, offer["review"]) || !verify(writer, "test-acceptance", body, contract["signature"]) {
		return unavailable
	}
	return nil
}
