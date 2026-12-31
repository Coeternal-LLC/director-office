package signing

// SSH signatures (the format `ssh-keygen -Y sign` makes, PROTOCOL.sshsig) for Ed25519 keys,
// written out by hand so the image needs no ssh binary. Entries check with the same tool as
// the operator log:
//
//	printf %s <entry_sha256> | ssh-keygen -Y verify -f allowed_signers -I company -n coeternal-company -s sig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
)

const (
	sshsigMagic   = "SSHSIG"
	sshsigVersion = 1
	sshEd25519    = "ssh-ed25519"
	armorBegin    = "-----BEGIN SSH SIGNATURE-----"
	armorEnd      = "-----END SSH SIGNATURE-----"
)

func sshString(b []byte) []byte {
	out := make([]byte, 4+len(b))
	binary.BigEndian.PutUint32(out, uint32(len(b)))
	copy(out[4:], b)
	return out
}

func ed25519Blob(pub ed25519.PublicKey) []byte {
	return append(sshString([]byte(sshEd25519)), sshString(pub)...)
}

// PublicKeyLine is the OpenSSH authorized_keys form: "ssh-ed25519 AAAA... [comment]".
func PublicKeyLine(pub ed25519.PublicKey, comment string) string {
	return strings.TrimSpace(sshEd25519 + " " + base64.StdEncoding.EncodeToString(ed25519Blob(pub)) + " " + comment)
}

func signedData(namespace string, message []byte) []byte {
	h := sha512.Sum512(message)
	var b bytes.Buffer
	b.WriteString(sshsigMagic)
	b.Write(sshString([]byte(namespace)))
	b.Write(sshString(nil)) // reserved
	b.Write(sshString([]byte("sha512")))
	b.Write(sshString(h[:]))
	return b.Bytes()
}

// SSHSign returns an armored SSH signature over message.
func SSHSign(key ed25519.PrivateKey, namespace string, message []byte) string {
	pub := key.Public().(ed25519.PublicKey)
	sig := ed25519.Sign(key, signedData(namespace, message))
	var b bytes.Buffer
	b.WriteString(sshsigMagic)
	binary.Write(&b, binary.BigEndian, uint32(sshsigVersion))
	b.Write(sshString(ed25519Blob(pub)))
	b.Write(sshString([]byte(namespace)))
	b.Write(sshString(nil))
	b.Write(sshString([]byte("sha512")))
	b.Write(sshString(append(sshString([]byte(sshEd25519)), sshString(sig)...)))
	enc := base64.StdEncoding.EncodeToString(b.Bytes())
	var out strings.Builder
	out.WriteString(armorBegin + "\n")
	for len(enc) > 70 {
		out.WriteString(enc[:70] + "\n")
		enc = enc[70:]
	}
	out.WriteString(enc + "\n" + armorEnd + "\n")
	return out.String()
}

type reader struct{ b []byte }

func (r *reader) str() ([]byte, error) {
	if len(r.b) < 4 {
		return nil, errors.New("sshsig: truncated")
	}
	n := binary.BigEndian.Uint32(r.b)
	if uint32(len(r.b)-4) < n {
		return nil, errors.New("sshsig: truncated")
	}
	s := r.b[4 : 4+n]
	r.b = r.b[4+n:]
	return s, nil
}

// ParsePublicKeyLine reads an "ssh-ed25519 AAAA..." line.
func ParsePublicKeyLine(line string) (ed25519.PublicKey, error) {
	f := strings.Fields(line)
	if len(f) < 2 || f[0] != sshEd25519 {
		return nil, errors.New("sshsig: not an ssh-ed25519 key line")
	}
	blob, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil {
		return nil, err
	}
	r := &reader{blob}
	alg, err := r.str()
	if err != nil || string(alg) != sshEd25519 {
		return nil, errors.New("sshsig: bad key blob")
	}
	pub, err := r.str()
	if err != nil || len(pub) != ed25519.PublicKeySize || len(r.b) != 0 {
		return nil, errors.New("sshsig: bad key blob")
	}
	return ed25519.PublicKey(pub), nil
}

// SSHVerify checks an armored SSH signature by pub over message in namespace.
func SSHVerify(pub ed25519.PublicKey, namespace string, message []byte, armored string) error {
	s := strings.TrimSpace(armored)
	if !strings.HasPrefix(s, armorBegin) || !strings.HasSuffix(s, armorEnd) {
		return errors.New("sshsig: missing armor")
	}
	body := strings.Join(strings.Fields(s[len(armorBegin):len(s)-len(armorEnd)]), "")
	raw, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return err
	}
	if !bytes.HasPrefix(raw, []byte(sshsigMagic)) || len(raw) < len(sshsigMagic)+4 {
		return errors.New("sshsig: bad magic")
	}
	r := &reader{raw[len(sshsigMagic):]}
	if binary.BigEndian.Uint32(r.b) != sshsigVersion {
		return errors.New("sshsig: unsupported version")
	}
	r.b = r.b[4:]
	keyBlob, err := r.str()
	if err != nil {
		return err
	}
	ns, err := r.str()
	if err != nil {
		return err
	}
	if _, err := r.str(); err != nil { // reserved
		return err
	}
	hashAlg, err := r.str()
	if err != nil {
		return err
	}
	sigBlob, err := r.str()
	if err != nil {
		return err
	}
	if len(r.b) != 0 {
		return errors.New("sshsig: trailing data")
	}
	if !bytes.Equal(keyBlob, ed25519Blob(pub)) {
		return errors.New("sshsig: signed by a different key")
	}
	if string(ns) != namespace {
		return errors.New("sshsig: wrong namespace")
	}
	if string(hashAlg) != "sha512" {
		return errors.New("sshsig: unsupported hash")
	}
	sr := &reader{sigBlob}
	alg, err := sr.str()
	if err != nil || string(alg) != sshEd25519 {
		return errors.New("sshsig: bad signature blob")
	}
	sig, err := sr.str()
	if err != nil || len(sr.b) != 0 {
		return errors.New("sshsig: bad signature blob")
	}
	if !ed25519.Verify(pub, signedData(namespace, message), sig) {
		return errors.New("sshsig: signature invalid")
	}
	return nil
}
