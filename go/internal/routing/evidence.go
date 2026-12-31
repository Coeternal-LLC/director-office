package routing

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/model"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
)

func sha(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Check the open file, without following symlinks. The verifier has only the
// public keys. Signing policy and attesting inference are independent roles.
func envelope(path, ns, key string) (map[string]any, string, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, "", invalid
	}
	defer file.Close()
	const max = 65536
	st, err := file.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > max || st.Mode().Perm()&0077 != 0 {
		return nil, "", invalid
	}
	stat, ok := st.Sys().(*syscall.Stat_t)
	if !ok || stat.Nlink != 1 {
		return nil, "", invalid
	}
	raw, err := io.ReadAll(io.LimitReader(file, max+1))
	if err != nil || len(raw) > max || !utf8.Valid(raw) {
		return nil, "", invalid
	}
	value, err := jcs.Decode(raw)
	env, _ := value.(map[string]any)
	body, ok := env["body"].(map[string]any)
	sig, _ := env["signature"].(string)
	if err != nil || !ok || len(env) != 2 {
		return nil, "", invalid
	}
	message, err := jcs.Encode(body)
	signature := signing.Signature{Alg: signing.Ed25519, PublicKey: key, Sig: sig}
	if err != nil || signing.VerifyNS(signature, ns, string(message)) != nil {
		return nil, "", invalid
	}
	return body, sig, nil
}

func readPlan(home, authority string) (plan, string, error) {
	body, _, err := envelope(filepath.Join(home, "routes.json"), policyNS, authority)
	if err != nil {
		return plan{}, "", err
	}
	raw, err := jcs.Encode(body)
	var p plan
	if err != nil || json.Unmarshal(raw, &p) != nil {
		return plan{}, "", invalid
	}
	expected, err := jcs.Marshal(p)
	if err != nil || !bytes.Equal(raw, expected) {
		return plan{}, "", invalid
	}
	return p, sha(raw), nil
}

// Publish a complete, private request without replacing an earlier one.
// It carries commitments and a fresh nonce, never prompts or credentials.
func publish(home string, raw []byte) (string, error) {
	id := sha(raw)
	file, err := os.CreateTemp(home, ".binding-")
	if err != nil {
		return "", err
	}
	defer os.Remove(file.Name())
	if _, err = file.Write(raw); err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err != nil || closeErr != nil {
		return "", invalid
	}
	return id, os.Link(file.Name(), filepath.Join(home, id+".request"))
}

func (r *routes) confirm(route string, call model.Call) (map[string]any, error) {
	response, _ := call["response"].(map[string]any)
	if !r.identity(route, response) || r.check() != nil {
		return nil, invalid
	}
	receiptHash, err := jcs.Hash(call["receipt"])
	if err != nil {
		return nil, err
	}
	responseHash, err := jcs.Hash(response)
	if err != nil {
		return nil, err
	}
	return r.witness(map[string]any{
		"schema": "coeternal.director-result/v1", "route": route, "request_sha256": call["request_sha256"], "response_sha256": responseHash,
		"receipt_sha256": receiptHash, "response_id": response["id"],
	})
}

func (r *routes) witness(request map[string]any) (map[string]any, error) {
	var nonce [32]byte
	rand.Read(nonce[:])
	request["nonce"] = hex.EncodeToString(nonce[:])
	request["policy"], request["model"], request["created_at"] = r.digest, r.plan.Director, time.Now().Unix()
	request["weights_sha256"], request["charter_sha256"] = r.plan.Weights, r.plan.Charter
	raw, err := jcs.Marshal(request)
	if err != nil {
		return nil, err
	}
	id, err := publish(r.home, raw)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(r.home, id+".proof")
	deadline := time.Now().Add(r.wait)
	for {
		if _, err := os.Lstat(path); err == nil {
			break
		} else if !os.IsNotExist(err) {
			return nil, invalid
		}
		left := time.Until(deadline)
		if left <= 0 {
			return nil, invalid
		}
		time.Sleep(min(left, 25*time.Millisecond))
	}
	proof, sig, err := envelope(path, proofNS, r.plan.Witness)
	if err != nil || time.Now().After(deadline) {
		return nil, invalid
	}
	binding, err := jcs.Encode(proof["binding"])
	evidence, _ := proof["evidence_sha256"].(string)
	if err != nil || !bytes.Equal(raw, binding) || proof["verified"] != true || !validDigest.MatchString(evidence) || r.check() != nil {
		return nil, invalid
	}
	return map[string]any{"request": id, "evidence": proof, "signature": sig}, nil
}
