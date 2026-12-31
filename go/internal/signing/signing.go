// Package signing signs company log entries: every entry carries one signature per algorithm.
//
//   - ssh-ed25519: SSH signature format (`ssh-keygen -Y verify`), namespace coeternal-company.
//     Key derived inside the TEE from the dstack key service.
//   - slh-dsa-sha2-128s: FIPS 205 hash-based signature (pure mode, context coeternal-company).
//     It rests only on SHA-256, so it holds if elliptic curves or lattices fall. Key generated
//     inside the TEE on first start and kept on the encrypted data disk.
//
// Both public keys are bound to the TEE by the startup attestation entry. The signed message
// is the entry_sha256 hex string.
package signing

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/cloudflare/circl/sign/slhdsa"
)

const (
	Namespace         = "coeternal-company"
	OperatorNamespace = "coeternal-operator" // operator entries in the company record
	Ed25519           = "ssh-ed25519"
	SLHDSA            = "slh-dsa-sha2-128s"
)

// Algs lists the algorithms a verifier requires on every entry.
var Algs = []string{Ed25519, SLHDSA}

// Key names one public key the log uses.
type Key struct {
	Alg       string `json:"alg"`
	PublicKey string `json:"public_key"`
}

// Signature is one algorithm's signature over an entry hash.
type Signature struct {
	Alg       string `json:"alg"`
	PublicKey string `json:"public_key"`
	Sig       string `json:"sig"`
}

type Signer struct {
	ed  ed25519.PrivateKey
	slh slhdsa.PrivateKey
}

func NewSigner(ed25519Seed []byte, slh slhdsa.PrivateKey) (*Signer, error) {
	if len(ed25519Seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("ed25519 seed is %d bytes, want %d", len(ed25519Seed), ed25519.SeedSize)
	}
	return &Signer{ed: ed25519.NewKeyFromSeed(ed25519Seed), slh: slh}, nil
}

func (s *Signer) PublicKeys() []Key {
	slhPub, _ := s.slh.PublicKey().MarshalBinary()
	return []Key{
		{Ed25519, PublicKeyLine(s.ed.Public().(ed25519.PublicKey), "")},
		{SLHDSA, base64.StdEncoding.EncodeToString(slhPub)},
	}
}

func (s *Signer) Sign(message string) ([]Signature, error) { return s.SignNS(Namespace, message) }

// SignNS signs message in namespace with every algorithm.
func (s *Signer) SignNS(namespace, message string) ([]Signature, error) {
	keys := s.PublicKeys()
	slhSig, err := slhdsa.SignRandomized(&s.slh, rand.Reader, slhdsa.NewMessage([]byte(message)), []byte(namespace))
	if err != nil {
		return nil, err
	}
	return []Signature{
		{Ed25519, keys[0].PublicKey, SSHSign(s.ed, namespace, []byte(message))},
		{SLHDSA, keys[1].PublicKey, base64.StdEncoding.EncodeToString(slhSig)},
	}, nil
}

// NewSLHKey generates a fresh SLH-DSA-SHA2-128s key.
func NewSLHKey() (slhdsa.PrivateKey, error) {
	_, sk, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHA2_128s)
	return sk, err
}

// LoadOrCreateSLHKey keeps the SLH-DSA key on the TEE's encrypted data disk, in the raw
// FIPS 205 layout (SK.seed || SK.prf || PK.seed || PK.root, 64 bytes); created once, reused after.
func LoadOrCreateSLHKey(path string) (slhdsa.PrivateKey, error) {
	sk := slhdsa.PrivateKey{ID: slhdsa.SHA2_128s}
	if b, err := os.ReadFile(path); err == nil {
		return sk, sk.UnmarshalBinary(b)
	} else if !errors.Is(err, os.ErrNotExist) {
		return sk, err
	}
	sk, err := NewSLHKey()
	if err != nil {
		return sk, err
	}
	b, err := sk.MarshalBinary()
	if err != nil {
		return sk, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return sk, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return sk, err
	}
	return sk, os.Rename(tmp, path)
}

// Verify checks one signature over message in the company namespace. It does not check whether
// the key is trusted.
func Verify(sig Signature, message string) error { return VerifyNS(sig, Namespace, message) }

// VerifyNS checks one signature over message in namespace (SSH namespace, SLH-DSA context).
func VerifyNS(sig Signature, namespace, message string) error {
	if sig.Alg == "" || sig.PublicKey == "" || sig.Sig == "" {
		return errors.New("incomplete signature")
	}
	switch sig.Alg {
	case Ed25519:
		pub, err := ParsePublicKeyLine(sig.PublicKey)
		if err != nil {
			return err
		}
		return SSHVerify(pub, namespace, []byte(message), sig.Sig)
	case SLHDSA:
		raw, err := base64.StdEncoding.DecodeString(sig.PublicKey)
		if err != nil {
			return err
		}
		pub := slhdsa.PublicKey{ID: slhdsa.SHA2_128s}
		if err := pub.UnmarshalBinary(raw); err != nil {
			return err
		}
		s, err := base64.StdEncoding.DecodeString(sig.Sig)
		if err != nil {
			return err
		}
		if !slhdsa.Verify(&pub, slhdsa.NewMessage([]byte(message)), s, []byte(namespace)) {
			return errors.New("slh-dsa: signature invalid")
		}
		return nil
	}
	return fmt.Errorf("unknown algorithm %q", sig.Alg)
}
