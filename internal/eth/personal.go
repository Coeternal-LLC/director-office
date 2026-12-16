package eth

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// PersonalHash is the EIP-191 hash a wallet signs for personal_sign:
// keccak256("\x19Ethereum Signed Message:\n" + len(message) + message).
func PersonalHash(message []byte) []byte {
	return Keccak256([]byte("\x19Ethereum Signed Message:\n"+strconv.Itoa(len(message))), message)
}

// PersonalSign signs message as personal_sign does and returns the 65-byte signature r || s || v,
// v being 27 or 28, as 0x hex.
func (a *Account) PersonalSign(message []byte) string {
	sig := ecdsa.SignCompact(a.key, PersonalHash(message), false) // v || r || s
	return "0x" + hex.EncodeToString(append(append([]byte{}, sig[1:]...), sig[0]))
}

// PersonalSigner recovers the address that made a personal_sign signature.
func PersonalSigner(message []byte, signature string) ([20]byte, error) {
	b, err := hex.DecodeString(strings.TrimPrefix(signature, "0x"))
	if err != nil || len(b) != 65 {
		return [20]byte{}, fmt.Errorf("signature must be 65 bytes of hex")
	}
	v := b[64]
	if v < 27 {
		v += 27
	}
	pub, _, err := ecdsa.RecoverCompact(append([]byte{v}, b[:64]...), PersonalHash(message))
	if err != nil {
		return [20]byte{}, err
	}
	var addr [20]byte
	copy(addr[:], Keccak256(pub.SerializeUncompressed()[1:])[12:])
	return addr, nil
}
