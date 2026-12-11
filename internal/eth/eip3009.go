package eth

import (
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"

	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// EIP-3009 "transfer with authorization", as USDC implements it: the holder of the funds signs
// a typed message off chain, and anyone (here, an account that holds ETH for gas) submits it.
// The holder never needs ETH, and each authorization's nonce can be used once.

var (
	eip712DomainType = Keccak256([]byte("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"))
	transferAuthType = Keccak256([]byte("TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"))
	transferAuthSel  = Keccak256([]byte("transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32)"))[:4]
	authStateSel     = Keccak256([]byte("authorizationState(address,bytes32)"))[:4]
	balanceOfSel     = Keccak256([]byte("balanceOf(address)"))[:4]
	domainSepSel     = Keccak256([]byte("DOMAIN_SEPARATOR()"))[:4]
)

func word(b []byte) []byte      { return append(make([]byte, 32-len(b)), b...) }
func wordInt(n *big.Int) []byte { return n.FillBytes(make([]byte, 32)) }

// DomainSeparator is the EIP-712 domain separator of a token contract.
func DomainSeparator(name, version string, chainID uint64, contract [20]byte) []byte {
	return Keccak256(eip712DomainType, Keccak256([]byte(name)), Keccak256([]byte(version)),
		wordInt(new(big.Int).SetUint64(chainID)), word(contract[:]))
}

// TransferAuthorization is one signed EIP-3009 transfer.
type TransferAuthorization struct {
	From, To                       [20]byte
	Value, ValidAfter, ValidBefore *big.Int
	Nonce                          [32]byte
	V                              uint8
	R, S                           [32]byte
}

// Digest is the EIP-712 hash the holder signs.
func (t *TransferAuthorization) Digest(domainSeparator []byte) []byte {
	st := Keccak256(transferAuthType, word(t.From[:]), word(t.To[:]), wordInt(t.Value), wordInt(t.ValidAfter),
		wordInt(t.ValidBefore), t.Nonce[:])
	return Keccak256([]byte{0x19, 0x01}, domainSeparator, st)
}

// SignTransferAuthorization fills in t's signature by a, which must be t.From.
func (a *Account) SignTransferAuthorization(t *TransferAuthorization, domainSeparator []byte) error {
	if a.Address != t.From {
		return fmt.Errorf("authorization is from %s, not this account", ChecksumAddress(t.From))
	}
	sig := ecdsa.SignCompact(a.key, t.Digest(domainSeparator), false)
	t.V = sig[0]
	copy(t.R[:], sig[1:33])
	copy(t.S[:], sig[33:65])
	return nil
}

// Signer recovers who signed t.
func (t *TransferAuthorization) Signer(domainSeparator []byte) ([20]byte, error) {
	sig := append([]byte{t.V}, append(t.R[:], t.S[:]...)...)
	pub, _, err := ecdsa.RecoverCompact(sig, t.Digest(domainSeparator))
	if err != nil {
		return [20]byte{}, err
	}
	var a [20]byte
	copy(a[:], Keccak256(pub.SerializeUncompressed()[1:])[12:])
	return a, nil
}

// Calldata is the token call that executes t.
func (t *TransferAuthorization) Calldata() []byte {
	out := append([]byte{}, transferAuthSel...)
	for _, w := range [][]byte{word(t.From[:]), word(t.To[:]), wordInt(t.Value), wordInt(t.ValidAfter),
		wordInt(t.ValidBefore), t.Nonce[:], wordInt(big.NewInt(int64(t.V))), t.R[:], t.S[:]} {
		out = append(out, w...)
	}
	return out
}

// CallContract runs a read-only call at the latest block.
func (c *RPC) CallContract(to [20]byte, data []byte) ([]byte, error) {
	var out string
	if err := c.Call("eth_call", []any{map[string]any{"to": Hex(to[:]), "data": Hex(data)}, "latest"}, &out); err != nil {
		return nil, err
	}
	return hexDecode(out)
}

// TokenBalance is an ERC-20 balance.
func (c *RPC) TokenBalance(token, owner [20]byte) (*big.Int, error) {
	out, err := c.CallContract(token, append(append([]byte{}, balanceOfSel...), word(owner[:])...))
	if err != nil {
		return nil, err
	}
	return new(big.Int).SetBytes(out), nil
}

// AuthorizationUsed reports whether an EIP-3009 nonce of authorizer has been used or canceled.
func (c *RPC) AuthorizationUsed(token, authorizer [20]byte, nonce [32]byte) (bool, error) {
	out, err := c.CallContract(token, append(append(append([]byte{}, authStateSel...), word(authorizer[:])...), nonce[:]...))
	if err != nil {
		return false, err
	}
	return new(big.Int).SetBytes(out).Sign() != 0, nil
}

// TokenDomainSeparator reads a token's DOMAIN_SEPARATOR().
func (c *RPC) TokenDomainSeparator(token [20]byte) ([]byte, error) {
	return c.CallContract(token, domainSepSel)
}

func hexDecode(s string) ([]byte, error) {
	s = strings.TrimPrefix(s, "0x")
	if len(s)%2 == 1 {
		s = "0" + s
	}
	return hex.DecodeString(s)
}
