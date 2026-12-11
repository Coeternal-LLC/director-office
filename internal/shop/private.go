package shop

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
)

// Vault keeps what buyers write (their inscriptions) out of the public log: each order's private
// part is one file, encrypted with a key derived inside the TEE, and the public log carries only
// a commitment to it.
//
// The commitment is an HMAC under a second TEE-derived key rather than a plain hash, so a short
// text cannot be guessed and checked against the public log. The office can show that a
// commitment matches a value; nobody else can, until the record is opened to someone.
//
// This is the order-scoped start of the private record planned on feature/records (docs/records.md),
// which will widen it to every withheld value and add export to recipient keys.
type Vault struct {
	Dir  string
	aead cipher.AEAD
	mac  []byte
}

// NewVault derives the encryption and commitment keys from a 32-byte TEE-derived seed.
func NewVault(dir string, seed []byte) (*Vault, error) {
	if len(seed) < 32 {
		return nil, fmt.Errorf("vault seed must be at least 32 bytes")
	}
	derive := func(label string) []byte {
		h := hmac.New(sha256.New, seed)
		h.Write([]byte("coeternal/private-record/" + label))
		return h.Sum(nil)
	}
	block, err := aes.NewCipher(derive("aes-256-gcm"))
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Vault{Dir: dir, aead: aead, mac: derive("commitment")}, nil
}

// Commit is the public commitment to one private value of one order.
func (v *Vault) Commit(orderID, field, value string) string {
	h := hmac.New(sha256.New, v.mac)
	h.Write([]byte(orderID + "\x00" + field + "\x00" + value))
	return hex.EncodeToString(h.Sum(nil))
}

// Withheld is the public stand-in for a private value.
func (v *Vault) Withheld(orderID, field, value string) map[string]any {
	return map[string]any{"withheld": "private", "commitment": v.Commit(orderID, field, value)}
}

var orderIDPattern = regexp.MustCompile(`^[0-9a-f]{16}$`)

func (v *Vault) path(orderID string) (string, error) {
	if !orderIDPattern.MatchString(orderID) {
		return "", fmt.Errorf("bad order id")
	}
	return filepath.Join(v.Dir, orderID+".enc"), nil
}

// Save writes an order's private record durably; it refuses to overwrite one.
func (v *Vault) Save(orderID string, record map[string]any) error {
	p, err := v.path(orderID)
	if err != nil {
		return err
	}
	plain, err := json.Marshal(record)
	if err != nil {
		return err
	}
	nonce := make([]byte, v.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	sealed := v.aead.Seal(nonce, nonce, plain, []byte(orderID))
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(sealed); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Load reads and decrypts an order's private record.
func (v *Vault) Load(orderID string) (map[string]any, error) {
	p, err := v.path(orderID)
	if err != nil {
		return nil, err
	}
	sealed, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	n := v.aead.NonceSize()
	if len(sealed) < n {
		return nil, fmt.Errorf("private record for %s is truncated", orderID)
	}
	plain, err := v.aead.Open(nil, sealed[:n], sealed[n:], []byte(orderID))
	if err != nil {
		return nil, fmt.Errorf("private record for %s does not decrypt: %w", orderID, err)
	}
	var rec map[string]any
	return rec, json.Unmarshal(plain, &rec)
}
