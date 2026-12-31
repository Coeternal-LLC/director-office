package inspectcmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/private"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
)

// These are portable snapshots of one stopped company, never its live
// service directory. The two companies use separate manifests and readers.
type files map[string][]byte
type inventory struct {
	Head, Commerce, Manifest string
	Entries                  int
}

var allowed = regexp.MustCompile(`^(entries\.jsonl|head\.json|operations\.json|private/[0-9]{6,12}\.age|sealed/[a-zA-Z0-9_-]{1,80}\.age|commerce/(entries\.jsonl|head\.json|writer\.pub))$`)

func snapshot(dir string) (files, error) { return readSnapshot(dir, false) }

func readSnapshot(dir string, restricted bool) (files, error) {
	data := files{}
	remaining := int64(128 << 20)
	err := filepath.WalkDir(dir, func(name string, item fs.DirEntry, err error) error {
		if err != nil {
			return invalid
		}
		rel, err := filepath.Rel(dir, name)
		if err != nil {
			return invalid
		}
		info, err := item.Info()
		if err != nil || restricted && info.Mode().Perm()&0077 != 0 {
			return invalid
		}
		if item.IsDir() {
			if rel == "." || rel == "private" || rel == "commerce" || rel == "sealed" {
				return nil
			}
			return invalid
		}
		if !allowed.MatchString(rel) || !info.Mode().IsRegular() || info.Size() > remaining {
			return invalid
		}
		remaining -= info.Size()
		data[rel], err = os.ReadFile(name)
		return err
	})
	return data, err
}
func (data files) manifest() string {
	hashes := map[string]string{}
	for k, b := range data {
		hashes[k] = e.SHA(b)
	}
	h, _ := jcs.Hash(hashes)
	return h
}

func inspectFiles(data files) (inventory, error) {
	var v inventory
	sale := false
	for k, b := range data {
		if !allowed.MatchString(k) || len(b) == 0 || strings.HasSuffix(k, ".age") && !bytes.HasPrefix(b, []byte("-----BEGIN AGE ENCRYPTED FILE-----")) {
			return v, invalid
		}
		if strings.HasPrefix(k, "commerce/") {
			sale = true
		}
	}
	v.Manifest = data.manifest()
	for _, prefix := range []string{"", "commerce/"} {
		if prefix != "" && !sale {
			continue
		}
		raw := data[prefix+"entries.jsonl"]
		rows, err := entry.ReadJSONL(bytes.NewReader(raw))
		if err != nil || len(rows) == 0 || raw[len(raw)-1] != '\n' {
			return v, invalid
		}
		tip := entry.Str(rows[len(rows)-1]["entry_sha256"])
		var head struct {
			Entries int    `json:"entries"`
			SHA     string `json:"sha256"`
		}
		if e.Decode(data[prefix+"head.json"], &head) != nil || head.Entries != len(rows) || !e.Digest(tip) || head.SHA != tip {
			return v, invalid
		}
		if prefix == "" {
			if len(entry.VerifyChain(rows, true)) != 0 {
				return v, invalid
			}
			v.Head, v.Entries = tip, len(rows)
		} else {
			pub, err := signing.ParsePublicKeyLine(strings.TrimSpace(string(data[prefix+"writer.pub"])))
			if err != nil {
				return v, invalid
			}
			var prev any
			for i, row := range rows {
				sig, h := entry.Str(row["signature"]), row["entry_sha256"]
				delete(row, "signature")
				delete(row, "entry_sha256")
				canonical, err := jcs.Marshal(row)
				if err != nil || row["seq"] != float64(i) || row["previous"] != prev || e.SHA(canonical) != h ||
					signing.SSHVerify(pub, "coeternal-commerce-row-v1", canonical, sig) != nil {
					return v, invalid
				}
				prev = h
			}
			v.Commerce = tip
		}
	}
	return v, nil
}

// The source and destination independently obtain the current external fence.
// A bundle cannot supply its own keys, authorize execution or revive a writer.
type permit struct {
	Action, Company, Source, Target, Manifest, Recipient, Model, Charter, Fence string
	Epoch, Issued, Until                                                        int64
}

type endorsement[T any] struct {
	Body             T
	Creator, Witness string
}

// The approval keys come from independent local pins, never from the packet.
func (p endorsement[T]) verify(ns string) (map[string]string, error) {
	a, err := signing.ParsePublicKeyLine(os.Getenv("OFFICE_CREATOR_KEY"))
	if err != nil {
		return nil, invalid
	}
	w, err := signing.ParsePublicKeyLine(os.Getenv("OFFICE_WITNESS_KEY"))
	if err != nil || bytes.Equal(a, w) {
		return nil, invalid
	}
	raw, err := jcs.Marshal(p.Body)
	if err != nil || signing.SSHVerify(a, ns, raw, p.Creator) != nil || signing.SSHVerify(w, ns, raw, p.Witness) != nil {
		return nil, invalid
	}
	return map[string]string{string(a): "approver", string(w): "witness"}, nil
}

func authority(path, op string, now time.Time) (permit, error) {
	var packet endorsement[permit]
	b, err := os.ReadFile(path)
	if err != nil || e.Decode(b, &packet) != nil {
		return permit{}, invalid
	}
	p := packet.Body
	if p.Action != op || (p.Company != "creator" && p.Company != "spirit") || !e.ID(p.Source) || !e.ID(p.Target) || p.Source == p.Target ||
		!e.Digest(p.Manifest) || !e.Digest(p.Model) || !e.Digest(p.Charter) || !e.Digest(p.Fence) || p.Fence != os.Getenv("OFFICE_CURRENT_FENCE") ||
		p.Epoch <= 0 || p.Epoch > e.Max || p.Issued > now.Unix() || p.Until <= now.Unix() || p.Until-p.Issued > 900 || p.Issued < 1 {
		return permit{}, invalid
	}
	_, err = packet.verify("coeternal-office-continuity-v1")
	return p, err
}

func identity() (*age.HybridIdentity, error) {
	path := os.Getenv("OFFICE_RECOVERY_IDENTITY")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 65536 {
		return nil, invalid
	}
	key, err := os.ReadFile(path)
	if err != nil {
		return nil, invalid
	}
	defer clear(key)
	id, err := age.ParseHybridIdentity(strings.TrimSpace(string(key)))
	if err != nil {
		return nil, invalid
	}
	return id, nil
}

func exclusive(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if other := f.Close(); err == nil {
		err = other
	}
	return err
}
func (p permit) binding() (string, error) {
	p.Action = ""
	p.Issued, p.Until = 0, 0
	return jcs.Hash(p)
}
func transport(op, source, out, proof string, now time.Time) (any, error) {
	p, err := authority(proof, op, now)
	if err != nil {
		return nil, err
	}
	digest, err := p.binding()
	if err != nil {
		return nil, err
	}
	if op == "pack" {
		data, err := snapshot(source)
		if err != nil {
			return nil, err
		}
		inv, err := inspectFiles(data)
		if err != nil || inv.Manifest != p.Manifest {
			return nil, invalid
		}
		recipients, names, err := private.ParseRecipients(p.Recipient)
		if err != nil || len(names) != 1 || names[0] != p.Recipient {
			return nil, invalid
		}
		sealed, err := private.Seal(map[string]any{"binding": digest, "files": data}, recipients)
		if err != nil || time.Now().Unix() >= p.Until {
			return nil, invalid
		}
		return map[string]string{"binding": digest, "ciphertext_sha256": e.SHA(sealed)}, exclusive(out, sealed)
	}
	id, err := identity()
	if err != nil || id.Recipient().String() != p.Recipient {
		return nil, invalid
	}
	sealed, err := os.ReadFile(source)
	if err != nil || len(sealed) > 256<<20 {
		return nil, invalid
	}
	opened, err := private.Open(sealed, id)
	if err != nil || opened["binding"] != digest {
		return nil, invalid
	}
	var data files
	raw, err := json.Marshal(opened["files"])
	if err != nil || json.Unmarshal(raw, &data) != nil {
		return nil, invalid
	}
	inv, err := inspectFiles(data)
	if err != nil || inv.Manifest != p.Manifest || time.Now().Unix() >= p.Until {
		return nil, invalid
	}
	// A stopped staging directory is never selected by a running process.
	// A crash cannot leave a ready marker on a partial snapshot.
	if err = os.Mkdir(out, 0700); err != nil {
		return nil, err
	}
	for name, b := range data {
		dest := filepath.Join(out, name)
		if os.MkdirAll(filepath.Dir(dest), 0700) != nil || exclusive(dest, b) != nil {
			return nil, invalid
		}
	}
	stored, err := snapshot(out)
	if err != nil {
		return nil, invalid
	}
	checked, err := inspectFiles(stored)
	if err != nil || checked != inv {
		return nil, invalid
	}
	return map[string]any{"standby": inv, "binding": digest, "execution": false}, exclusive(out+".standby", []byte(digest+"\n"))
}

// Offline recovery emits one explicitly selected record into a new private
// file. No provider or running Office key is required.
func recoverRecord(company, digest, path, out string) (any, error) {
	if (company != "creator" && company != "spirit") || !e.Digest(digest) {
		return nil, invalid
	}
	id, err := identity()
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	record, err := private.Open(b, id)
	if err != nil || record["schema"] != "office.archive/v1" || record["company"] != company || record["digest"] != digest {
		return nil, invalid
	}
	raw, err := jcs.Marshal(record["record"])
	if err != nil || e.SHA(raw) != digest {
		return nil, invalid
	}
	return fmt.Sprintf("recovered %s", digest), exclusive(out, raw)
}
