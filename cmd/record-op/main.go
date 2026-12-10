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
//	record-op sign-source -record DIR -operator NAME -source REPO -files A,B -document TITLE -entity NAME -capacity TEXT
//	    decision adopting a document for an entity: names the committed source and the
//	    SHA-256 of each listed file; refuses a source with uncommitted changes
//
// Signing, on the operator's own machine:
//
//	printf %s <entry_sha256> | ssh-keygen -Y sign -f ~/.ssh/coeternal_operator -n coeternal-operator > sig
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Coeternal-LLC/director-office/internal/entry"
	"github.com/Coeternal-LLC/director-office/internal/record"
	"github.com/Coeternal-LLC/director-office/internal/signing"
)

func main() {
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
	entity := fs.String("entity", "", "legal name of the entity adopting it")
	capacity := fs.String("capacity", "", "capacity in which the operator signs for the entity")
	fs.Parse(os.Args[2:])
	var err error
	switch os.Args[1] {
	case "add-key":
		err = addKey(*dir, *op, *keyFile)
	case "cover":
		err = cover(*dir, *op)
	case "attach":
		err = attach(*dir, *entryFile, *keyFile, *sigFile)
	case "sign-source":
		err = signSource(*dir, *op, *source, *files, *document, *entity, *capacity)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: record-op add-key|cover|attach|sign-source -record DIR [-operator NAME] [-key KEY.pub] [-entry FILE] [-sig SIGFILE]\n"+
		"       [-source REPO -files A,B -document TITLE -entity NAME -capacity TEXT]")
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

func signSource(dir, name, repo, files, document, entity, capacity string) error {
	if document == "" || entity == "" || capacity == "" {
		return fmt.Errorf("-document, -entity and -capacity are required")
	}
	src, err := sourceEvidence(repo, files)
	if err != nil {
		return err
	}
	return newEntry(dir, name, entry.Entry{"kind": "decision", "operation": "sign",
		"action": fmt.Sprintf("adopted %s for %s, signing as %s", document, entity, capacity),
		"system": "governance", "evidence": map[string]any{"adoption": map[string]any{
			"document": document, "entity": entity, "capacity": capacity, "source": src}}})
}
