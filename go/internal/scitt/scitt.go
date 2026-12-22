// Package scitt puts the company record in the form of the IETF's transparency architecture (SCITT,
// RFC 9943), so that anyone's tools can check it.
//
//   - A signed statement is a writer's COSE signature over the hash of one entry file. The entry stays
//     as it is, byte for byte, with its own signatures; the statement points at it (RFC 9995).
//   - The log is a Merkle tree over statements, in the order they were registered.
//   - A head is the log's signature over the tree's root at one size. RFC 9942 receipts at one size all
//     sign that same root, so one head is enough to make the receipt of any statement, by anyone.
//   - Two heads and a consistency proof show that the log only grew.
//
// The log's key is a separate key: RFC 9943 forbids using one key for two purposes, and a writer that
// signed its own receipts would be vouching for itself.
package scitt

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"
)

// Labels. COSE header parameters (RFC 9052, 9597, 9942, 9995) and CWT claims (RFC 8392).
const (
	hAlg, hContentType, hKid, hClaims        = 1, 3, 4, 15
	hHashAlg, hPreimageType, hLocation       = 258, 259, 260
	hReceipts, hVDS, hProofs                 = 394, 395, 396
	claimIss, claimSub, claimIat             = 1, 2, 6
	proofInclusion, proofConsistency   int64 = -1, -2

	algEd25519 int64 = -19 // RFC 9864
	algSHA256  int64 = -16 // RFC 9054
	vdsRFC9162 int64 = 1
	sign1Tag         = 18
	EntryType        = "application/json"
)

type Key struct {
	private ed25519.PrivateKey
	Public  ed25519.PublicKey
}

func NewKey(seed []byte) (*Key, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("seed is %d bytes, want %d", len(seed), ed25519.SeedSize)
	}
	k := ed25519.NewKeyFromSeed(seed)
	return &Key{k, k.Public().(ed25519.PublicKey)}, nil
}

// KeyID is the RFC 9679 thumbprint of the key: the hash of its COSE_Key.
func KeyID(pub ed25519.PublicKey) []byte {
	h := sha256.Sum256(Encode(map[int64]any{1: 1, -1: 6, -2: []byte(pub)})) // OKP, Ed25519, x
	return h[:]
}

type sign1 struct {
	protected   []byte
	headers     map[int64]any
	unprotected map[int64]any
	payload     []byte // nil when detached
	signature   []byte
}

func toBeSigned(protected, payload []byte) []byte {
	return Encode([]any{"Signature1", protected, []byte{}, payload})
}

func (s *sign1) encode() []byte {
	var p any
	if s.payload != nil {
		p = s.payload
	}
	return Encode(Tagged{sign1Tag, []any{s.protected, s.unprotected, p, s.signature}})
}

func seal(k *Key, headers map[int64]any, payload []byte) *sign1 {
	headers[hAlg], headers[hKid] = algEd25519, KeyID(k.Public)
	prot := Encode(headers)
	return &sign1{prot, headers, map[int64]any{}, payload, ed25519.Sign(k.private, toBeSigned(prot, payload))}
}

func parse(b []byte) (*sign1, error) {
	v, err := Decode(b)
	if err != nil {
		return nil, err
	}
	t, ok := v.(Tagged)
	if !ok || t.Tag != sign1Tag {
		return nil, errors.New("not a COSE_Sign1")
	}
	a, ok := t.Value.([]any)
	if !ok || len(a) != 4 {
		return nil, errors.New("not a COSE_Sign1")
	}
	s := &sign1{}
	var ok1, ok2, ok3, ok4 bool
	s.protected, ok1 = a[0].([]byte)
	s.unprotected, ok2 = a[1].(map[int64]any)
	s.signature, ok3 = a[3].([]byte)
	if s.payload, ok4 = a[2].([]byte); a[2] == nil {
		ok4 = true
	}
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return nil, errors.New("malformed COSE_Sign1")
	}
	h, err := Decode(s.protected)
	if err != nil {
		return nil, fmt.Errorf("protected header: %w", err)
	}
	if s.headers, ok = h.(map[int64]any); !ok {
		return nil, errors.New("protected header is not a map")
	}
	return s, nil
}

func (s *sign1) verify(pub ed25519.PublicKey, payload []byte) error {
	if s.headers[hAlg] != any(algEd25519) {
		return errors.New("algorithm is not Ed25519")
	}
	if kid, _ := s.headers[hKid].([]byte); !bytes.Equal(kid, KeyID(pub)) {
		return errors.New("signed by a different key")
	}
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, toBeSigned(s.protected, payload), s.signature) {
		return errors.New("signature invalid")
	}
	return nil
}

// Subject is what a statement is about.
type Subject struct {
	Issuer   string // who signs, as an address
	Subject  string // the entry, as "company/12"
	Location string // the entry's path in the record
}

// Statement is a writer's signed statement about one entry file. It carries no time of its own: the
// entry has one, and the heads that cover the statement show when it was in the log. So the same
// entry and key always give the same statement, and nobody has to keep it.
func Statement(k *Key, about Subject, file []byte) []byte {
	h := sha256.Sum256(file)
	return seal(k, map[int64]any{
		hClaims:       map[int64]any{claimIss: about.Issuer, claimSub: about.Subject},
		hHashAlg:      algSHA256,
		hPreimageType: EntryType,
		hLocation:     about.Location,
	}, h[:]).encode()
}

// CheckStatement verifies a statement. file may be nil: then only the signature is checked.
func CheckStatement(stmt []byte, pub ed25519.PublicKey, file []byte) (Subject, error) {
	var about Subject
	s, err := parse(stmt)
	if err != nil {
		return about, err
	}
	if err := s.verify(pub, s.payload); err != nil {
		return about, err
	}
	about = s.about()
	if about.Issuer == "" || about.Subject == "" {
		return about, errors.New("statement names no issuer or no subject")
	}
	if s.headers[hHashAlg] != any(algSHA256) {
		return about, errors.New("payload is not a SHA-256 hash")
	}
	if file != nil {
		if h := sha256.Sum256(file); !bytes.Equal(h[:], s.payload) {
			return about, errors.New("the entry is not the one the statement was made about")
		}
	}
	return about, nil
}

// registered is the form a statement has in the log: without unprotected headers, where receipts go.
func registered(stmt []byte) ([]byte, error) {
	s, err := parse(stmt)
	if err != nil {
		return nil, err
	}
	s.unprotected = map[int64]any{}
	return s.encode(), nil
}

// Log is a list of registered statements, in order.
type Log struct {
	Statements [][]byte
	leaves     [][]byte
}

// Register appends a statement. The caller has checked it against the registration policy.
func (l *Log) Register(stmt []byte) (index int, err error) {
	r, err := registered(stmt)
	if err != nil {
		return 0, err
	}
	l.Statements, l.leaves = append(l.Statements, r), append(l.leaves, LeafHash(r))
	return len(l.leaves) - 1, nil
}

func (l *Log) Size() int            { return len(l.leaves) }
func (l *Log) Root(size int) []byte { return Root(l.leaves[:size]) }

// headName is a head's subject. RFC 9942 leaves the tree's size out of what is signed, and a proof can
// pass under two sizes (leaf 3 of 5 and of 7 have equally long paths). So the size is in the signed name.
func headName(size int) string { return fmt.Sprintf("head/%d", size) }

func (s *sign1) checkSize(size int) error {
	c, _ := s.headers[hClaims].(map[int64]any)
	if c[claimSub] != any(headName(size)) {
		return errors.New("the signature is for a different tree size")
	}
	return nil
}

// Head signs the root at the current size. issuer is the log's address.
func (l *Log) Head(k *Key, issuer string, at time.Time) ([]byte, error) {
	if l.Size() == 0 {
		return nil, errors.New("the log is empty")
	}
	s := seal(k, map[int64]any{
		hVDS:    vdsRFC9162,
		hClaims: map[int64]any{claimIss: issuer, claimSub: headName(l.Size()), claimIat: at.Unix()},
	}, l.Root(l.Size()))
	s.unprotected = map[int64]any{hProofs: map[int64]any{proofInclusion: []any{l.proof(l.Size()-1, l.Size())}}}
	s.payload = nil
	return s.encode(), nil
}

func (l *Log) proof(index, size int) []byte {
	return Encode([]any{int64(size), int64(index), hashes(InclusionPath(l.leaves[:size], index))})
}

func hashes(path [][]byte) []any {
	out := make([]any, len(path))
	for i, p := range path {
		out[i] = p
	}
	return out
}

func readProof(b []byte) (x, y int, path [][]byte, err error) {
	v, err := Decode(b)
	if err != nil {
		return 0, 0, nil, err
	}
	a, ok := v.([]any)
	if !ok || len(a) != 3 {
		return 0, 0, nil, errors.New("malformed proof")
	}
	xi, ok1 := a[0].(int64)
	yi, ok2 := a[1].(int64)
	ps, ok3 := a[2].([]any)
	if !ok1 || !ok2 || !ok3 || len(ps) > 64 || xi < 0 || yi < 0 || xi > 1<<40 || yi > 1<<40 {
		return 0, 0, nil, errors.New("malformed proof")
	}
	for _, p := range ps {
		h, ok := p.([]byte)
		if !ok || len(h) != sha256.Size {
			return 0, 0, nil, errors.New("malformed proof")
		}
		path = append(path, h)
	}
	return int(xi), int(yi), path, nil
}

func (s *sign1) proof(kind int64) (int, int, [][]byte, error) {
	if s.headers[hVDS] != any(vdsRFC9162) {
		return 0, 0, nil, errors.New("not a receipt for an RFC 9162 tree")
	}
	m, _ := s.unprotected[hProofs].(map[int64]any)
	list, _ := m[kind].([]any)
	if len(list) != 1 {
		return 0, 0, nil, errors.New("receipt does not carry exactly one proof of this kind")
	}
	b, _ := list[0].([]byte)
	return readProof(b)
}

// headSize is the tree size a head was made for.
func headSize(head []byte) (*sign1, int, error) {
	s, err := parse(head)
	if err != nil {
		return nil, 0, err
	}
	size, _, _, err := s.proof(proofInclusion)
	return s, size, err
}

// CheckHead verifies the log's signature over the statements it was made for, and returns how many.
func (l *Log) CheckHead(head []byte, pub ed25519.PublicKey) (int, error) {
	s, size, err := headSize(head)
	if err != nil {
		return 0, err
	}
	if size < 1 || size > l.Size() {
		return 0, fmt.Errorf("head is for %d statements and the log holds %d", size, l.Size())
	}
	if err := s.checkSize(size); err != nil {
		return 0, err
	}
	return size, s.verify(pub, l.Root(size))
}

// Receipt turns a head into the receipt of one statement. It needs no key.
func (l *Log) Receipt(head []byte, index int) ([]byte, error) {
	s, size, err := headSize(head)
	if err != nil {
		return nil, err
	}
	if size > l.Size() || index < 0 || index >= size {
		return nil, errors.New("the head does not cover this statement")
	}
	s.unprotected = map[int64]any{hProofs: map[int64]any{proofInclusion: []any{l.proof(index, size)}}}
	return s.encode(), nil
}

// Growth turns a head into a receipt that the log at an earlier size is a prefix of it.
func (l *Log) Growth(head []byte, from int) ([]byte, error) {
	s, size, err := headSize(head)
	if err != nil {
		return nil, err
	}
	if from < 1 || from > size || size > l.Size() {
		return nil, errors.New("the head does not cover this size")
	}
	s.unprotected = map[int64]any{hProofs: map[int64]any{proofConsistency: []any{
		Encode([]any{int64(from), int64(size), hashes(ConsistencyPath(l.leaves[:size], from))})}}}
	return s.encode(), nil
}

// CheckReceipt verifies that the log with this key holds the statement. It needs nothing else.
func CheckReceipt(receipt, stmt []byte, pub ed25519.PublicKey) (index, size int, err error) {
	s, err := parse(receipt)
	if err != nil {
		return 0, 0, err
	}
	size, index, path, err := s.proof(proofInclusion)
	if err != nil {
		return 0, 0, err
	}
	if err := s.checkSize(size); err != nil {
		return 0, 0, err
	}
	r, err := registered(stmt)
	if err != nil {
		return 0, 0, err
	}
	root, err := RootFromInclusion(LeafHash(r), index, size, path)
	if err != nil {
		return 0, 0, err
	}
	return index, size, s.verify(pub, root)
}

// CheckGrowth verifies a growth receipt between two roots the caller holds.
func CheckGrowth(receipt, oldRoot, newRoot []byte, pub ed25519.PublicKey) error {
	s, err := parse(receipt)
	if err != nil {
		return err
	}
	from, to, path, err := s.proof(proofConsistency)
	if err != nil {
		return err
	}
	if err := s.checkSize(to); err != nil {
		return err
	}
	if err := VerifyConsistency(from, to, oldRoot, newRoot, path); err != nil {
		return err
	}
	return s.verify(pub, newRoot)
}

// Transparent is the statement with its receipt inside (RFC 9943 section 7).
func Transparent(stmt, receipt []byte) ([]byte, error) {
	s, err := parse(stmt)
	if err != nil {
		return nil, err
	}
	s.unprotected[hReceipts] = []any{receipt}
	return s.encode(), nil
}

// Receipts are the receipts inside a transparent statement.
func Receipts(stmt []byte) ([][]byte, error) {
	s, err := parse(stmt)
	if err != nil {
		return nil, err
	}
	list, _ := s.unprotected[hReceipts].([]any)
	var out [][]byte
	for _, r := range list {
		if b, ok := r.([]byte); ok {
			out = append(out, b)
		}
	}
	return out, nil
}

// Describe reads what a statement is about without checking its signature.
func Describe(stmt []byte) (Subject, error) {
	s, err := parse(stmt)
	if err != nil {
		return Subject{}, err
	}
	return s.about(), nil
}

func (s *sign1) about() Subject {
	var a Subject
	c, _ := s.headers[hClaims].(map[int64]any)
	a.Issuer, _ = c[claimIss].(string)
	a.Subject, _ = c[claimSub].(string)
	a.Location, _ = s.headers[hLocation].(string)
	return a
}
