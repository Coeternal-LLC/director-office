package signing

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func testSigner(t *testing.T, seed byte) *Signer {
	t.Helper()
	slh, err := NewSLHKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSigner(bytes.Repeat([]byte{seed}, 32), slh)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSignVerifyEachAlgorithm(t *testing.T) {
	s := testSigner(t, 7)
	msg := "3f1a" + strings.Repeat("0", 60)
	sigs, err := s.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(sigs) != 2 || sigs[0].Alg != Ed25519 || sigs[1].Alg != SLHDSA {
		t.Fatalf("unexpected signatures %+v", sigs)
	}
	if n := len(sigs[1].Sig); n < 10000 {
		t.Fatalf("SLH-DSA-SHA2-128s signature should be 7856 bytes, base64 %d chars", n)
	}
	for _, sig := range sigs {
		if err := Verify(sig, msg); err != nil {
			t.Errorf("%s: %v", sig.Alg, err)
		}
		if err := Verify(sig, msg+"x"); err == nil {
			t.Errorf("%s: verified a different message", sig.Alg)
		}
	}
	other := testSigner(t, 8).PublicKeys()
	for i, sig := range sigs {
		sig.PublicKey = other[i].PublicKey
		if err := Verify(sig, msg); err == nil {
			t.Errorf("%s: verified under another key", sig.Alg)
		}
	}
}

// The Ed25519 signatures must check with OpenSSH itself, as the operator log's do.
func TestSSHKeygenAccepts(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	s := testSigner(t, 9)
	msg := "abc123"
	sigs, _ := s.Sign(msg)
	dir := t.TempDir()
	allowed, sigFile := filepath.Join(dir, "allowed"), filepath.Join(dir, "sig")
	os.WriteFile(allowed, []byte(`company namespaces="`+Namespace+`" `+sigs[0].PublicKey+"\n"), 0o600)
	os.WriteFile(sigFile, []byte(sigs[0].Sig), 0o600)
	cmd := exec.Command("ssh-keygen", "-Y", "verify", "-f", allowed, "-I", "company", "-n", Namespace, "-s", sigFile)
	cmd.Stdin = strings.NewReader(msg)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen rejected the signature: %v\n%s", err, out)
	}
}

func TestSLHKeyPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys", SLHDSA+".sk")
	a, err := LoadOrCreateSLHKey(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadOrCreateSLHKey(path)
	if err != nil || !a.Equal(b) {
		t.Fatalf("reloaded key differs: %v", err)
	}
	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0o600 || st.Size() != 64 {
		t.Fatalf("key file mode %v size %d, want 0600 and 64 bytes", st.Mode().Perm(), st.Size())
	}
}
