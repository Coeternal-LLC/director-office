// Package eth is the small part of Ethereum the office needs to post anchors: an account from a
// secp256k1 key, EIP-1559 transaction signing, and a JSON-RPC client. Base is an Ethereum L2, so
// the same code serves Base mainnet and Base Sepolia.
//
// Cross-checked against viem in eth_test.go (fixed vectors), so a mistake here cannot silently
// produce transactions other software would read differently.
package eth

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"
)

func Keccak256(parts ...[]byte) []byte {
	h := sha3.NewLegacyKeccak256()
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// Account is an Ethereum account held as a raw 32-byte secp256k1 private key.
type Account struct {
	key     *secp256k1.PrivateKey
	Address [20]byte
}

func NewAccount(priv []byte) (*Account, error) {
	if len(priv) != 32 {
		return nil, fmt.Errorf("secp256k1 key must be 32 bytes, got %d", len(priv))
	}
	k := secp256k1.PrivKeyFromBytes(priv)
	if k.Key.IsZero() {
		return nil, fmt.Errorf("secp256k1 key is zero or out of range")
	}
	pub := k.PubKey().SerializeUncompressed() // 0x04 || X || Y
	a := &Account{key: k}
	copy(a.Address[:], Keccak256(pub[1:])[12:])
	return a, nil
}

// PublicKey is the compressed public key, hex.
func (a *Account) PublicKey() string { return hex.EncodeToString(a.key.PubKey().SerializeCompressed()) }

// Hex is the EIP-55 checksummed address.
func (a *Account) Hex() string { return ChecksumAddress(a.Address) }

func ChecksumAddress(addr [20]byte) string {
	low := hex.EncodeToString(addr[:])
	h := hex.EncodeToString(Keccak256([]byte(low)))
	var b strings.Builder
	b.WriteString("0x")
	for i, c := range low {
		if c >= 'a' && h[i] >= '8' {
			c -= 'a' - 'A'
		}
		b.WriteRune(c)
	}
	return b.String()
}

// Tx is an EIP-1559 (type 2) transaction with an empty access list.
type Tx struct {
	ChainID              uint64
	Nonce                uint64
	MaxPriorityFeePerGas *big.Int
	MaxFeePerGas         *big.Int
	Gas                  uint64
	To                   [20]byte
	Value                *big.Int
	Data                 []byte
}

func (t *Tx) fields() []any {
	return []any{u64(t.ChainID), u64(t.Nonce), bigOrZero(t.MaxPriorityFeePerGas), bigOrZero(t.MaxFeePerGas),
		u64(t.Gas), t.To[:], bigOrZero(t.Value), t.Data, []any{}}
}

// SigningHash is keccak256(0x02 || rlp([chainId, nonce, maxPriorityFee, maxFee, gas, to, value, data, accessList])).
func (t *Tx) SigningHash() []byte {
	return Keccak256([]byte{0x02}, RLP(t.fields()))
}

// Sign returns the raw signed transaction (0x02 || rlp([..., yParity, r, s])) and its hash.
func (a *Account) Sign(t *Tx) (raw []byte, hash []byte, err error) {
	sig := ecdsa.SignCompact(a.key, t.SigningHash(), false) // deterministic (RFC 6979), low S
	rec := sig[0] - 27
	if rec > 1 {
		return nil, nil, fmt.Errorf("unexpected recovery code %d", sig[0])
	}
	f := append(t.fields(), u64(uint64(rec)), trim(sig[1:33]), trim(sig[33:65]))
	raw = append([]byte{0x02}, RLP(f)...)
	return raw, Keccak256(raw), nil
}

// Sender recovers the signer's address from a raw type 2 transaction (used by tests and checks).
func Sender(raw []byte, t *Tx) ([20]byte, error) {
	var out [20]byte
	items, err := decodeList(raw[1:])
	if err != nil || len(items) != 12 {
		return out, fmt.Errorf("not a type 2 transaction")
	}
	sig := make([]byte, 65)
	v := new(big.Int).SetBytes(items[9]).Uint64()
	sig[0] = byte(27 + v)
	copy(sig[1+32-len(items[10]):33], items[10])
	copy(sig[33+32-len(items[11]):65], items[11])
	pub, _, err := ecdsa.RecoverCompact(sig, t.SigningHash())
	if err != nil {
		return out, err
	}
	copy(out[:], Keccak256(pub.SerializeUncompressed()[1:])[12:])
	return out, nil
}

func ParseAddress(s string) ([20]byte, error) {
	var a [20]byte
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil || len(b) != 20 {
		return a, fmt.Errorf("bad address %q", s)
	}
	copy(a[:], b)
	return a, nil
}

// --- RLP (bytes and lists only, which is all a transaction needs) ---

type u64 uint64

func bigOrZero(b *big.Int) *big.Int {
	if b == nil {
		return new(big.Int)
	}
	return b
}

func trim(b []byte) []byte {
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}
	return b
}

// RLP encodes []byte, string, u64, *big.Int (non-negative) and []any.
func RLP(v any) []byte {
	switch x := v.(type) {
	case []byte:
		if len(x) == 1 && x[0] < 0x80 {
			return []byte{x[0]}
		}
		return append(rlpHeader(0x80, len(x)), x...)
	case string:
		return RLP([]byte(x))
	case u64:
		return RLP(trim(new(big.Int).SetUint64(uint64(x)).Bytes()))
	case *big.Int:
		if x.Sign() < 0 {
			panic("rlp: negative integer")
		}
		return RLP(x.Bytes())
	case []any:
		var body []byte
		for _, item := range x {
			body = append(body, RLP(item)...)
		}
		return append(rlpHeader(0xc0, len(body)), body...)
	}
	panic(fmt.Sprintf("rlp: unsupported %T", v))
}

func rlpHeader(base byte, n int) []byte {
	if n < 56 {
		return []byte{base + byte(n)}
	}
	l := trim(new(big.Int).SetInt64(int64(n)).Bytes())
	return append([]byte{base + 55 + byte(len(l))}, l...)
}

// decodeList decodes one RLP list of byte strings (no nested lists except an empty access list,
// returned as nil).
func decodeList(b []byte) ([][]byte, error) {
	body, rest, err := rlpItem(b, true)
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("rlp: bad list")
	}
	var out [][]byte
	for len(body) > 0 {
		if body[0] >= 0xc0 {
			_, r, err := rlpItem(body, true)
			if err != nil {
				return nil, err
			}
			out, body = append(out, nil), r
			continue
		}
		item, r, err := rlpItem(body, false)
		if err != nil {
			return nil, err
		}
		out, body = append(out, item), r
	}
	return out, nil
}

func rlpItem(b []byte, list bool) (content, rest []byte, err error) {
	if len(b) == 0 {
		return nil, nil, fmt.Errorf("rlp: empty")
	}
	p := b[0]
	base := byte(0x80)
	if list {
		base = 0xc0
		if p < 0xc0 {
			return nil, nil, fmt.Errorf("rlp: want list")
		}
	} else if p < 0x80 {
		return b[:1], b[1:], nil
	} else if p >= 0xc0 {
		return nil, nil, fmt.Errorf("rlp: want string")
	}
	var n, off int
	if p < base+56 {
		n, off = int(p-base), 1
	} else {
		ll := int(p - base - 55)
		if len(b) < 1+ll {
			return nil, nil, fmt.Errorf("rlp: short")
		}
		n, off = int(new(big.Int).SetBytes(b[1:1+ll]).Int64()), 1+ll
	}
	if len(b) < off+n {
		return nil, nil, fmt.Errorf("rlp: short")
	}
	return b[off : off+n], b[off+n:], nil
}

// DecodeTx reads a raw type 2 transaction back into its fields and its sender (used by tests
// that stand in for a chain).
func DecodeTx(raw []byte) (*Tx, [20]byte, error) {
	var from [20]byte
	if len(raw) < 2 || raw[0] != 0x02 {
		return nil, from, fmt.Errorf("not a type 2 transaction")
	}
	items, err := decodeList(raw[1:])
	if err != nil || len(items) != 12 || len(items[5]) != 20 {
		return nil, from, fmt.Errorf("not a type 2 transaction")
	}
	n := func(b []byte) uint64 { return new(big.Int).SetBytes(b).Uint64() }
	t := &Tx{ChainID: n(items[0]), Nonce: n(items[1]), MaxPriorityFeePerGas: new(big.Int).SetBytes(items[2]),
		MaxFeePerGas: new(big.Int).SetBytes(items[3]), Gas: n(items[4]), Value: new(big.Int).SetBytes(items[6]), Data: items[7]}
	copy(t.To[:], items[5])
	from, err = Sender(raw, t)
	return t, from, err
}

// ParseTransferAuthorization reads transferWithAuthorization calldata back (used by tests).
func ParseTransferAuthorization(data []byte) (*TransferAuthorization, error) {
	if len(data) != 4+9*32 || string(data[:4]) != string(transferAuthSel) {
		return nil, fmt.Errorf("not transferWithAuthorization calldata")
	}
	w := func(i int) []byte { return data[4+32*i : 4+32*(i+1)] }
	t := &TransferAuthorization{Value: new(big.Int).SetBytes(w(2)), ValidAfter: new(big.Int).SetBytes(w(3)),
		ValidBefore: new(big.Int).SetBytes(w(4)), V: w(6)[31]}
	copy(t.From[:], w(0)[12:])
	copy(t.To[:], w(1)[12:])
	copy(t.Nonce[:], w(5))
	copy(t.R[:], w(7))
	copy(t.S[:], w(8))
	return t, nil
}
