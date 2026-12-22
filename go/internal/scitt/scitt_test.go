package scitt

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"
)

func key(t testing.TB, n byte) *Key {
	t.Helper()
	k, err := NewKey(bytes.Repeat([]byte{n}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func about(s string) Subject { return Subject{WriterBase + "company", s, "entries/" + s + ".json"} }

func filled(t testing.TB, k *Key, n int) (*Log, [][]byte) {
	t.Helper()
	l := &Log{}
	var stmts [][]byte
	for i := range n {
		s := Statement(k, about(string(rune('a'+i%26))), []byte{byte(i), byte(i >> 8)})
		if _, err := l.Register(s); err != nil {
			t.Fatal(err)
		}
		stmts = append(stmts, s)
	}
	return l, stmts
}

// Known answers for the RFC 9162 tree, from the certificate-transparency test data.
func TestTreeKnownAnswers(t *testing.T) {
	inputs := []string{"", "00", "10", "2021", "3031", "40414243", "5051525354555657", "606162636465666768696a6b6c6d6e6f"}
	roots := []string{
		"6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
		"fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
		"aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
		"d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
		"4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
		"76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
		"ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
		"5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328"}
	var leaves [][]byte
	for i, in := range inputs {
		b, _ := hex.DecodeString(in)
		leaves = append(leaves, LeafHash(b))
		if got := hex.EncodeToString(Root(leaves)); got != roots[i] {
			t.Errorf("size %d: root %s, want %s", i+1, got, roots[i])
		}
	}
}

func TestProofsAtEverySize(t *testing.T) {
	const max = 40
	var leaves [][]byte
	for i := range max {
		leaves = append(leaves, LeafHash([]byte{byte(i)}))
	}
	for n := 1; n <= max; n++ {
		root := Root(leaves[:n])
		for i := range n {
			path := InclusionPath(leaves[:n], i)
			if r, err := RootFromInclusion(leaves[i], i, n, path); err != nil || !bytes.Equal(r, root) {
				t.Fatalf("leaf %d of %d: %v", i, n, err)
			}
			if r, err := RootFromInclusion(leaves[(i+1)%max], i, n, path); err == nil && bytes.Equal(r, root) {
				t.Fatalf("leaf %d of %d: another leaf passes", i, n)
			}
		}
		for m := 1; m <= n; m++ {
			old, path := Root(leaves[:m]), ConsistencyPath(leaves[:n], m)
			if err := VerifyConsistency(m, n, old, root, path); err != nil {
				t.Fatalf("%d to %d: %v", m, n, err)
			}
			if VerifyConsistency(m, n, LeafHash([]byte("x")), root, path) == nil {
				t.Fatalf("%d to %d: a wrong old root passes", m, n)
			}
		}
	}
}

func TestReceipts(t *testing.T) {
	writer, log, other := key(t, 1), key(t, 2), key(t, 3)
	l, stmts := filled(t, writer, 13)
	head, err := l.Head(log, "https://example.org/log", time.Unix(1, 0))
	if err != nil {
		t.Fatal(err)
	}
	if n, err := l.CheckHead(head, log.Public); err != nil || n != 13 {
		t.Fatal(n, err)
	}
	for i, s := range stmts {
		r, err := l.Receipt(head, i)
		if err != nil {
			t.Fatal(err)
		}
		if at, n, err := CheckReceipt(r, s, log.Public); err != nil || at != i || n != 13 {
			t.Fatal(at, n, err)
		}
		if _, _, err := CheckReceipt(r, stmts[(i+1)%13], log.Public); err == nil {
			t.Fatal("receipt passes for another statement")
		}
		if _, _, err := CheckReceipt(r, s, other.Public); err == nil {
			t.Fatal("receipt passes under another log's key")
		}
		// With the receipt inside, it is still the same statement.
		full, err := Transparent(s, r)
		if err != nil {
			t.Fatal(err)
		}
		inside, _ := Receipts(full)
		if len(inside) != 1 {
			t.Fatal("no receipt inside")
		}
		if _, _, err := CheckReceipt(inside[0], full, log.Public); err != nil {
			t.Fatal(err)
		}
		if _, err := CheckStatement(full, writer.Public, []byte{byte(i), 0}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestGrowth(t *testing.T) {
	writer, logKey := key(t, 1), key(t, 2)
	l, _ := filled(t, writer, 9)
	old := l.Root(9)
	more, _ := filled(t, writer, 23)
	head, _ := more.Head(logKey, "log", time.Unix(2, 0))
	g, err := more.Growth(head, 9)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckGrowth(g, old, more.Root(23), logKey.Public); err != nil {
		t.Fatal(err)
	}
	// A log that dropped or changed an early statement cannot make this receipt.
	forked := &Log{}
	for i, s := range more.Statements {
		if i == 4 {
			s = Statement(writer, about("changed"), []byte("changed"))
		}
		forked.Register(s)
	}
	fh, _ := forked.Head(logKey, "log", time.Unix(2, 0))
	g, _ = forked.Growth(fh, 9)
	if CheckGrowth(g, old, forked.Root(23), logKey.Public) == nil {
		t.Fatal("a rewritten log passes as grown")
	}
}

func TestStatementIsStable(t *testing.T) {
	k := key(t, 1)
	a, b := Statement(k, about("company/1"), []byte("x")), Statement(k, about("company/1"), []byte("x"))
	if !bytes.Equal(a, b) {
		t.Fatal("the same entry gives two statements")
	}
	if _, err := CheckStatement(a, k.Public, []byte("y")); err == nil {
		t.Fatal("statement passes for a changed entry")
	}
}

func TestEveryFlippedBitFails(t *testing.T) {
	writer, logKey := key(t, 1), key(t, 2)
	l, stmts := filled(t, writer, 5)
	head, _ := l.Head(logKey, "log", time.Unix(1, 0))
	r, _ := l.Receipt(head, 3)
	flip := func(b []byte, i int) []byte { c := bytes.Clone(b); c[i/8] ^= 1 << (i % 8); return c }
	for i := range len(stmts[3]) * 8 {
		s := flip(stmts[3], i)
		if _, err := CheckStatement(s, writer.Public, []byte{3, 0}); err == nil {
			t.Fatalf("statement bit %d", i)
		}
		if _, _, err := CheckReceipt(r, s, logKey.Public); err == nil {
			t.Fatalf("receipt accepts statement with bit %d flipped", i)
		}
	}
	for i := range len(r) * 8 {
		if at, n, err := CheckReceipt(flip(r, i), stmts[3], logKey.Public); err == nil {
			t.Fatalf("receipt bit %d gives %d of %d", i, at, n)
		}
	}
}

func FuzzDecode(f *testing.F) {
	f.Add(Statement(key(f, 1), about("company/1"), []byte("x")))
	f.Fuzz(func(t *testing.T, b []byte) {
		if v, err := Decode(b); err == nil && !bytes.Equal(Encode(v), b) {
			t.Fatal("accepted a form it would not write")
		}
	})
}

func BenchmarkCheckReceipt(b *testing.B) {
	writer, logKey := key(b, 1), key(b, 2)
	l := &Log{}
	var s []byte
	for i := range 1 << 14 {
		var x [32]byte
		rand.Read(x[:])
		h := sha256.Sum256(x[:])
		s = Statement(writer, about(hex.EncodeToString(h[:4])), x[:])
		if _, err := l.Register(s); err != nil {
			b.Fatal(i, err)
		}
	}
	head, _ := l.Head(logKey, "log", time.Unix(1, 0))
	r, _ := l.Receipt(head, l.Size()-1)
	for b.Loop() {
		if _, _, err := CheckReceipt(r, s, logKey.Public); err != nil {
			b.Fatal(err)
		}
	}
}
