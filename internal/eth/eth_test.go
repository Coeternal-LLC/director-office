package eth

import (
	"encoding/hex"
	"math/big"
	"strings"
	"testing"
)

// Vectors produced by viem 2.21.0 (privateKeyToAccount(...).signTransaction), so this package
// agrees byte for byte with independent, widely used software.
var vectors = []struct {
	pk, addr string
	tx       Tx
	raw      string
	hash     string
}{
	{"4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318", "0x2c7536E3605D9C16a7a3D7b1898e529396a65c23",
		Tx{ChainID: 8453, Nonce: 0, MaxPriorityFeePerGas: big.NewInt(1000000), MaxFeePerGas: big.NewInt(12000000), Gas: 22000,
			To: mustAddr("0x2c7536E3605D9C16a7a3D7b1898e529396a65c23"), Value: big.NewInt(0),
			Data: mustHex("636f657465726e616c2d616e63686f722f76313a" + strings.Repeat("ab", 32))},
		"02f89e82210580830f424083b71b008255f0942c7536e3605d9c16a7a3d7b1898e529396a65c2380b4636f657465726e616c2d616e63686f722f76313aababababababababababababababababababababababababababababababababc080a02fcad49562e930a15f2aa3c0c1432f84baf68743b33dd03d4389b397d086b2aca05d91a31a1786a67d3111c4636cb7973879021227f04eb206b8f7148883123820",
		"f30dba1ad54f6d00e3a92d31856d979e1e317479dfae435efd92a032c2e2725a"},
	{"4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318", "0x2c7536E3605D9C16a7a3D7b1898e529396a65c23",
		Tx{ChainID: 84532, Nonce: 300, MaxPriorityFeePerGas: big.NewInt(0), MaxFeePerGas: big.NewInt(5000000000), Gas: 100000,
			To: mustAddr("0x3e3b98d2063fe0568e0ad99763e49527023dac72"), Value: mustBig("1234567890123456789"),
			Data: make([]byte, 100)},
		"02f8da83014a3482012c8085012a05f200830186a0943e3b98d2063fe0568e0ad99763e49527023dac7288112210f47de98115b86400000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000c080a07b8a13831b16d38162d2e613ac4d06520abdfa772fc9839cfab9da04b755e719a016edc17034b1b18d69be4b5a45f43637e7e52d336174db01066d30c0c72b61a9",
		"bf21c3b96ce76f5485b82b2df95e170d99b8636aa214577795e77c7474c5c7ab"},
	{"0000000000000000000000000000000000000000000000000000000000000001", "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf",
		Tx{ChainID: 8453, Nonce: 0, MaxPriorityFeePerGas: big.NewInt(1000000), MaxFeePerGas: big.NewInt(12000000), Gas: 22000,
			To: mustAddr("0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"), Value: big.NewInt(0),
			Data: mustHex("636f657465726e616c2d616e63686f722f76313a" + strings.Repeat("ab", 32))},
		"02f89e82210580830f424083b71b008255f0947e5f4552091a69125d5dfcb7b8c2659029395bdf80b4636f657465726e616c2d616e63686f722f76313aababababababababababababababababababababababababababababababababc080a0bac0f696a5643e0ec59c611d0ae581e041ea8a930e4437026f9af07ee3345932a059b837860a1d7d50efde174116ceac5d6b215d7f0eb147cd63f4f40ae5e9467c",
		"8b14a69da66481167d26d1cc2237cf1606eae2aa89ecc5980723ed3969747893"},
	// recovery id 1
	{"4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318", "0x2c7536E3605D9C16a7a3D7b1898e529396a65c23",
		Tx{ChainID: 8453, Nonce: 4, MaxPriorityFeePerGas: big.NewInt(1000000), MaxFeePerGas: big.NewInt(12000000), Gas: 22000,
			To: mustAddr("0x2c7536E3605D9C16a7a3D7b1898e529396a65c23"), Value: big.NewInt(0), Data: []byte{1}},
		"02f86a82210504830f424083b71b008255f0942c7536e3605d9c16a7a3d7b1898e529396a65c238001c001a07db2464ccd914ed2bfd74eca937c29ce95697e27e36b1b1fde192b932b470adba010f1b68d76c9212733d57308baa8b850f70aa3a8223014a042d52e46520843f7",
		"f5162b70764b8a45096826fe842ce9b20be01e74f99f90a77ce9260690a1a8f4"},
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func mustAddr(s string) [20]byte {
	a, err := ParseAddress(s)
	if err != nil {
		panic(err)
	}
	return a
}

func mustBig(s string) *big.Int { n, _ := new(big.Int).SetString(s, 10); return n }

func TestSignMatchesViem(t *testing.T) {
	for i, v := range vectors {
		a, err := NewAccount(mustHex(v.pk))
		if err != nil {
			t.Fatal(err)
		}
		if a.Hex() != v.addr {
			t.Errorf("%d: address %s, want %s", i, a.Hex(), v.addr)
		}
		raw, hash, err := a.Sign(&v.tx)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(raw) != v.raw {
			t.Errorf("%d: raw\n got %x\nwant %s", i, raw, v.raw)
		}
		if hex.EncodeToString(hash) != v.hash {
			t.Errorf("%d: hash %x, want %s", i, hash, v.hash)
		}
		from, err := Sender(raw, &v.tx)
		if err != nil || from != a.Address {
			t.Errorf("%d: sender %x err %v", i, from, err)
		}
	}
}

func TestRLP(t *testing.T) {
	cases := map[string]any{
		"80": []byte{}, "00": []byte{0}, "7f": []byte{0x7f}, "8180": []byte{0x80}, "c0": []any{},
		"83646f67": "dog", "c88363617483646f67": []any{"cat", "dog"}, "820400": u64(1024),
		"b8384c6f72656d20697073756d20646f6c6f722073697420616d65742c20636f6e7365637465747572206164697069736963696e6720656c6974": "Lorem ipsum dolor sit amet, consectetur adipisicing elit",
	}
	for want, v := range cases {
		if got := hex.EncodeToString(RLP(v)); got != want {
			t.Errorf("RLP(%v) = %s, want %s", v, got, want)
		}
	}
}

func TestFormatEther(t *testing.T) {
	for wei, want := range map[string]string{"0": "0", "1": "0.000000000000000001", "1000000000000000000": "1",
		"1500000000000000": "0.0015", "12345678900000000000": "12.3456789"} {
		if got := FormatEther(mustBig(wei)); got != want {
			t.Errorf("FormatEther(%s) = %s, want %s", wei, got, want)
		}
	}
}

func TestTransferTopic(t *testing.T) {
	if TransferTopic != "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef" {
		t.Fatal(TransferTopic)
	}
}

func TestTransferAuthorization(t *testing.T) {
	usdc, _ := ParseAddress("0x036CbD53842c5426634e7929541eC2318f3dCF7e")
	// DOMAIN_SEPARATOR() of Circle's USDC on Base Sepolia, read from the chain on 2026-12-05.
	ds := DomainSeparator("USDC", "2", 84532, usdc)
	if Hex(ds) != "0x71f17a3b2ff373b803d70a5a07c046c1a2bc8e89c09ef722fcb047abe94c9818" {
		t.Fatalf("domain separator %s", Hex(ds))
	}
	key := make([]byte, 32)
	key[31] = 7
	a, _ := NewAccount(key)
	to, _ := ParseAddress("0x00000000000000000000000000000000000b0b01")
	ta := &TransferAuthorization{From: a.Address, To: to, Value: big.NewInt(1000000), ValidAfter: big.NewInt(0),
		ValidBefore: big.NewInt(1900000000)}
	ta.Nonce[0] = 1
	if err := a.SignTransferAuthorization(ta, ds); err != nil {
		t.Fatal(err)
	}
	if who, err := ta.Signer(ds); err != nil || who != a.Address {
		t.Fatalf("signer %x %v", who, err)
	}
	if ta.V != 27 && ta.V != 28 {
		t.Fatalf("v %d", ta.V)
	}
	cd := ta.Calldata()
	if Hex(cd[:4]) != "0xe3ee160e" || len(cd) != 4+9*32 {
		t.Fatalf("calldata %s (%d bytes)", Hex(cd[:4]), len(cd))
	}
	other, _ := NewAccount(append(make([]byte, 31), 8))
	if err := other.SignTransferAuthorization(ta, ds); err == nil {
		t.Fatal("signed for someone else's funds")
	}
}
