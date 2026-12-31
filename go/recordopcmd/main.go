// Command record-op writes an operator's own entries into a company record (docs/record.md).
// It never sees a private key: it writes the entry, prints the hash to sign with ssh-keygen,
// and attaches the signature once made.
//
//	record-op add-key -record DIR -operator NAME -key KEY.pub
//	    registry entry adding the operator's SSH key; the first one in a record signs itself
//	record-op cover -record DIR -operator NAME
//	    attestation vouching for the operator's chain so far, covering its unsigned imported entries
//	record-op attach -record DIR -entry FILE -key KEY.pub -sig SIGFILE
//	    adds an ssh-keygen signature to an entry, after checking it
//	record-op attest-instrument -record DIR -operator NAME -instrument ID -seq SEQ
//	    attestation that an instrument was executed, pointing at the entry that records it
//	record-op sign-source -record DIR -operator NAME -key KEY.pub -source CHARTER -files A,B -document TITLE -as ROLE
//	    decision adopting a document for an entity, signed in the capacity ROLE (holding,
//	    operating or administrative-agent). It names the committed source and the SHA-256 of
//	    each listed file, and carries a Lean certificate, checked by the kernel against the
//	    charter at that commit, that the operator may sign in that capacity now. It refuses a
//	    source with uncommitted changes, and writes nothing without a certificate.
//
// Every command also takes -entity (the companies or trust the act was for: word, creator, spirit,
// trust, comma separated) and -capacity (the role it was done in, such as "sole member"), which go
// into the entry's entity and capacity fields.
//
// Signing, on the operator's own machine:
//
//	printf %s <entry_sha256> | ssh-keygen -Y sign -f ~/.ssh/coeternal_operator -n coeternal-operator > sig
package recordopcmd

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/record"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
)

func Main() {
	if len(os.Args) < 2 {
		usage()
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	dir := fs.String("record", ".", "record directory")
	op := fs.String("operator", "", "operator name, lowercase")
	keyFile := fs.String("key", "", "the operator's SSH public key file")
	entryFile := fs.String("entry", "", "entry file in the record")
	sigFile := fs.String("sig", "", "ssh-keygen signature file")
	source := fs.String("source", "", "git checkout holding the signed document")
	files := fs.String("files", "", "comma separated paths in the source to hash")
	document := fs.String("document", "", "title of the document adopted")
	as := fs.String("as", "", "capacity: holding, operating or administrative-agent")
	instrument := fs.String("instrument", "", "instrument attested as executed")
	seq := fs.Int("seq", -1, "seq of the operator entry recording the execution")
	ent := fs.String("entity", "", "entities the act was for: word, creator, spirit, trust (comma separated)")
	capa := fs.String("capacity", "", `capacity the act was done in, such as "sole member" or "manager"`)
	fs.Parse(os.Args[2:])
	var err error
	if actFor, err = record.ParseEntities(*ent); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	actAs = strings.TrimSpace(*capa)
	switch os.Args[1] {
	case "add-key":
		err = addKey(*dir, *op, *keyFile)
	case "cover":
		err = cover(*dir, *op)
	case "attach":
		err = attach(*dir, *entryFile, *keyFile, *sigFile)
	case "attest-instrument":
		err = attestInstrument(*dir, *op, *instrument, *seq)
	case "sign-source":
		err = signSource(*dir, *op, *keyFile, *source, *files, *document, *as)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: record-op add-key|cover|attach|attest-instrument|sign-source -record DIR [-operator NAME] [-key KEY.pub] [-entry FILE] [-sig SIGFILE]\n"+
		"       [-instrument ID -seq SEQ] [-source CHARTER -files A,B -document TITLE -as ROLE]")
	os.Exit(2)
}

// readKey reads an SSH public key file and returns it in the record's form: "ssh-ed25519 <base64>".
func readKey(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	pub, err := signing.ParsePublicKeyLine(strings.TrimSpace(string(b)))
	if err != nil {
		return "", fmt.Errorf("%s: %w (only ssh-ed25519 keys)", path, err)
	}
	return signing.PublicKeyLine(pub, ""), nil
}

// actFor and actAs are the -entity and -capacity flags, applied to the entry newEntry writes.
var (
	actFor []any
	actAs  string
)

// newEntry appends an unsigned operator act to the operator's chain and writes it.
func newEntry(dir, name string, fields entry.Entry) error {
	if name == "" {
		return fmt.Errorf("-operator is required")
	}
	if !record.IsRecord(dir) {
		return fmt.Errorf("%s is not a record (no record.json)", dir)
	}
	have, err := record.Load(dir)
	if err != nil {
		return err
	}
	w := record.OperatorPrefix + name
	ch := record.Chains(have)[w]
	var prev any
	if len(ch) > 0 {
		prev = ch[len(ch)-1]["entry_sha256"]
	}
	now := entry.Now()
	e := entry.Entry{}
	for _, f := range record.OperatorFields {
		e[f] = nil
	}
	for k, v := range map[string]any{"schema": record.OperatorSchema, "writer": w, "operator": name,
		"seq": float64(len(ch)), "prev_entry_sha256": prev, "type": record.TypeOperatorAct, "time": now,
		"time_quality": "exact", "recorded_at": now, "outcome": "success", "basis": "observed", "via": "record-op",
		"signatures": []any{}} {
		e[k] = v
	}
	if actFor != nil {
		e["entity"] = actFor
	}
	if actAs != "" {
		e["capacity"] = actAs
	}
	for k, v := range fields {
		e[k] = v
	}
	if fn, ok := e["evidence"].(func([]entry.Entry) any); ok {
		e["evidence"] = fn(ch)
	}
	if err := record.Seal(e); err != nil {
		return err
	}
	all := append(have, e)
	for _, p := range record.Verify(all, false) {
		return fmt.Errorf("the new entry would fail the record's check; nothing written: %s", p)
	}
	if _, err := record.Write(dir, []entry.Entry{e}); err != nil {
		return err
	}
	rel, _ := record.Path(e)
	h := entry.Str(e["entry_sha256"])
	fmt.Printf("wrote %s\nsign it:\n  printf %%s %s | ssh-keygen -Y sign -f ~/.ssh/coeternal_operator -n %s > sig\n"+
		"then:\n  record-op attach -record %s -entry %s -key ~/.ssh/coeternal_operator.pub -sig sig\n",
		rel, h, signing.OperatorNamespace, dir, rel)
	return nil
}

func addKey(dir, name, keyFile string) error {
	key, err := readKey(keyFile)
	if err != nil {
		return err
	}
	return newEntry(dir, name, entry.Entry{"kind": "decision", "operation": "create", "action": "added operator key",
		"system": record.RegistrySystem, "evidence": map[string]any{"registry": map[string]any{"change": "add",
			"operator": name, "keys": []any{map[string]any{"alg": signing.Ed25519, "public_key": key}}}}})
}

func cover(dir, name string) error {
	return newEntry(dir, name, entry.Entry{"kind": "attestation", "operation": "attest",
		"action": "vouched for this chain so far, imported entries included", "system": "company record",
		"evidence": func(ch []entry.Entry) any {
			if len(ch) == 0 {
				return nil
			}
			last := ch[len(ch)-1]
			return map[string]any{"covers": map[string]any{"seq": last["seq"], "entry_sha256": last["entry_sha256"]}}
		}})
}

func attach(dir, rel, keyFile, sigFile string) error {
	key, err := readKey(keyFile)
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(sigFile)
	if err != nil {
		return err
	}
	path := rel
	if !filepath.IsAbs(path) {
		path = filepath.Join(dir, rel)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	e, err := entry.Parse(b)
	if err != nil {
		return err
	}
	if e["schema"] != record.OperatorSchema {
		return fmt.Errorf("only operator entries take operator signatures")
	}
	s := signing.Signature{Alg: signing.Ed25519, PublicKey: key, Sig: string(sig)}
	if err := signing.VerifyNS(s, signing.OperatorNamespace, entry.Str(e["entry_sha256"])); err != nil {
		return fmt.Errorf("signature does not verify for this entry and key: %w", err)
	}
	list, _ := e["signatures"].([]any)
	for _, x := range record.Sigs(e) {
		if x.Alg == s.Alg && x.PublicKey == s.PublicKey {
			return fmt.Errorf("this key has already signed this entry")
		}
	}
	e["signatures"] = append(list, map[string]any{"alg": s.Alg, "public_key": s.PublicKey, "sig": s.Sig})
	out, err := record.File(e)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, out, 0o644); err != nil {
		return err
	}
	all, err := record.Load(dir)
	if err != nil {
		return err
	}
	p := record.Verify(all, true)
	fmt.Printf("attached; the record with -signatures now reports %d problems\n", len(p))
	for i, x := range p {
		if i == 5 {
			fmt.Printf("  ... and %d more\n", len(p)-5)
			break
		}
		fmt.Println("  " + x)
	}
	return nil
}

// sourceEvidence names a committed source: its remote, its commit, and the SHA-256 of each file.
// The worktree must be clean, so the hashes are those of the commit and not of local edits.
func sourceEvidence(repo, files string) (map[string]any, error) {
	if repo == "" || files == "" {
		return nil, fmt.Errorf("-source and -files are required")
	}
	git := func(args ...string) (string, error) {
		out, err := exec.Command("git", append([]string{"-C", repo}, args...)...).Output()
		return strings.TrimSpace(string(out)), err
	}
	commit, err := git("rev-parse", "HEAD")
	if err != nil {
		return nil, fmt.Errorf("%s is not a git checkout: %w", repo, err)
	}
	if dirty, err := git("status", "--porcelain", "--untracked-files=no"); err != nil || dirty != "" {
		return nil, fmt.Errorf("%s has uncommitted changes; commit them first", repo)
	}
	remote, _ := git("config", "--get", "remote.origin.url")
	hashes := map[string]any{}
	for _, f := range strings.Split(files, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if tracked, err := git("ls-files", "--error-unmatch", f); err != nil || tracked == "" {
			return nil, fmt.Errorf("%s is not a committed file in %s", f, repo)
		}
		b, err := os.ReadFile(filepath.Join(repo, f))
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(b)
		hashes[f] = hex.EncodeToString(sum[:])
	}
	return map[string]any{"repository": remote, "commit": commit, "sha256": hashes}, nil
}

func signSource(dir, name, keyFile, repo, files, document, as string) error {
	if document == "" || as == "" || keyFile == "" {
		return fmt.Errorf("-document, -as and -key are required")
	}
	key, err := readKey(keyFile)
	if err != nil {
		return err
	}
	src, err := sourceEvidence(repo, files)
	if err != nil {
		return err
	}
	all, err := record.Load(dir)
	if err != nil {
		return err
	}
	cert, err := certify(all, repo, name, key, as, time.Now())
	if err != nil {
		return err
	}
	rows, _, _ := schedule(repo)
	r := roles[as]
	entity := rows[r.row]
	sum := sha256.Sum256([]byte(cert))
	return newEntry(dir, name, entry.Entry{"kind": "decision", "operation": "sign",
		"action": fmt.Sprintf("adopted %s for %s, signing as %s", document, entity, r.capacity),
		"system": "governance", "evidence": map[string]any{"adoption": map[string]any{
			"document": document, "entity": entity, "role": r.row, "capacity": r.capacity, "key": key,
			"source": src, "certificate": map[string]any{"lean": cert, "sha256": hex.EncodeToString(sum[:]),
				"checker": "Lean kernel, decide +kernel, run in the source checkout at its commit"}}}})
}
