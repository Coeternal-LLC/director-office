package inspectcmd

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	e "github.com/Coeternal-LLC/director-office/go/internal/evidence"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
	"github.com/Coeternal-LLC/director-office/go/internal/signing"
)

const successorNS = "coeternal-office-successor-v1"

// Pin the approved replacement before reading any candidate-supplied rows.
type successorPlan struct {
	Source, Target, Fence, Lease   string
	Epoch                          int64
	Image, Compose, Version, Merge string
	Build                          int64
	Creator, Spirit                successorIdentity
}
type successorIdentity struct{ Manifest, Recipient, Charter, Model, App, Keys string }
type startupReview struct{ Head, QuoteReview string }
type observation struct {
	Plan                                        successorPlan
	Creator, Spirit                             startupReview
	VerifiedAt, Until                           int64
	OneWriter, CredentialsVerified, PendingHeld bool
	Deploy                                      *deployment
}

// The witnesses supply the distilled result of the unique ship run and
// deploy job. Don't accept an overall green workflow with skipped steps.
type deployment struct {
	Run                                                 int64
	Repository, Workflow, Head, Branch, Job, Conclusion string
	Steps                                               []struct{ Name, Conclusion string }
}

func (d deployment) matches(p successorPlan) bool {
	if d.Run < 1 || d.Run > e.Max || d.Run == p.Build || d.Repository != "Coeternal-LLC/director-office" ||
		d.Workflow != ".github/workflows/ship.yml" || d.Head != p.Merge || d.Branch != "main" || d.Job != "deploy" || d.Conclusion != "success" {
		return false
	}
	for _, name := range []string{"Register compose hash on-chain and update the CVM", "Health check"} {
		found := false
		for _, step := range d.Steps {
			if step.Name == name {
				if found || step.Conclusion != "success" {
					return false
				}
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func reviewFile(path string, limit int64) ([]byte, error) {
	i, err := os.Lstat(path)
	if err != nil || !i.Mode().IsRegular() || i.Size() > limit || i.Mode().Perm()&0077 != 0 {
		return nil, invalid
	}
	return os.ReadFile(path)
}

func successor(standby, active, proof string, now time.Time) (any, error) {
	start := time.Now()
	var packet endorsement[observation]
	raw, err := reviewFile(proof, 8<<20)
	if err != nil || e.Decode(raw, &packet) != nil {
		return nil, invalid
	}
	owners, err := packet.verify(successorNS)
	if err != nil {
		return nil, invalid
	}
	b, p := packet.Body, packet.Body.Plan
	pin, err := jcs.Hash(p)
	commit := func(s string) bool {
		return len(s) == 40 && strings.Trim(s, "0123456789abcdef") == "" && strings.Trim(s, "0") != ""
	}
	if err != nil || pin != os.Getenv("OFFICE_SUCCESSOR_PLAN") || p.Fence != os.Getenv("OFFICE_CURRENT_FENCE") ||
		!e.Digest(p.Fence) || !e.Digest(p.Lease) || !e.ID(p.Source) || !e.ID(p.Target) || p.Source == p.Target ||
		p.Epoch < 1 || p.Epoch > e.Max || !e.Digest(p.Image) || !e.Digest(p.Compose) ||
		!commit(p.Version) || !b.OneWriter || !b.CredentialsVerified || !b.PendingHeld ||
		b.VerifiedAt <= 0 || b.VerifiedAt > now.Unix() || b.Until <= now.Unix() || b.Until-b.VerifiedAt > 180 ||
		p.Creator.Recipient == p.Spirit.Recipient || b.Creator.QuoteReview == b.Spirit.QuoteReview {
		return nil, invalid
	}
	var run int64
	if b.Deploy != nil {
		if !commit(p.Merge) || p.Build < 1 || p.Build > e.Max || !b.Deploy.matches(p) {
			return nil, invalid
		}
		run = b.Deploy.Run
	} else if p.Build != 0 || p.Merge != "" {
		return nil, invalid
	}
	// Compare the same unmodified exports again after both verifications.
	checks := map[string]string{}
	for _, firm := range []struct {
		name   string
		id     successorIdentity
		review startupReview
	}{{"creator", p.Creator, b.Creator}, {"spirit", p.Spirit, b.Spirit}} {
		if !b.continues(standby, active, firm.name, firm.id, firm.review, owners, checks) {
			return nil, invalid
		}
	}
	for dir, manifest := range checks {
		f, err := readSnapshot(dir, true)
		if err != nil || f.manifest() != manifest {
			return nil, invalid
		}
	}
	again, err := reviewFile(proof, 8<<20)
	if err != nil || !bytes.Equal(raw, again) || now.Add(time.Since(start)).Unix() >= b.Until {
		return nil, invalid
	}
	return map[string]any{"execution": false, "successor_verified": true, "pending": "held", "plan": pin,
		"creator": b.Creator.Head, "spirit": b.Spirit.Head, "image": p.Image, "merge": p.Merge, "deploy_observed": b.Deploy != nil, "run": run, "proof_sha256": e.SHA(raw)}, nil
}

func (b observation) continues(standby, active, company string, id successorIdentity, review startupReview, owners, checks map[string]string) bool {
	p := b.Plan
	r, err := age.ParseHybridRecipient(id.Recipient)
	if err != nil || r.String() != id.Recipient || !e.Digest(id.Model) || !e.Digest(id.Charter) || !e.Digest(review.QuoteReview) {
		return false
	}
	from, to := filepath.Join(standby, company), filepath.Join(active, company)
	permit := permit{Source: p.Source, Target: p.Target, Epoch: p.Epoch, Fence: p.Fence, Company: company,
		Recipient: id.Recipient, Manifest: id.Manifest, Model: id.Model, Charter: id.Charter}
	binding, err := permit.binding()
	if err != nil {
		return false
	}
	marker, err := reviewFile(from+".standby", 65)
	if err != nil || string(marker) != binding+"\n" {
		return false
	}
	before, err := readSnapshot(from, true)
	if err != nil || before.manifest() != id.Manifest {
		return false
	}
	after, err := readSnapshot(to, true)
	if err != nil || len(before) != len(after) {
		return false
	}
	for k, data := range before {
		if k != "entries.jsonl" && k != "head.json" && !bytes.Equal(data, after[k]) {
			return false
		}
	}
	prefix, raw := before["entries.jsonl"], after["entries.jsonl"]
	if !bytes.HasPrefix(raw, prefix) || bytes.Count(raw[len(prefix):], []byte{'\n'}) != 1 {
		return false
	}
	old, err := inspectFiles(before)
	if err != nil {
		return false
	}
	next, err := inspectFiles(after)
	if err != nil || next.Entries != old.Entries+1 || next.Head != review.Head {
		return false
	}
	rows, err := entry.ReadJSONL(bytes.NewReader(raw))
	if err != nil || !retained(before["operations.json"], company, id.Charter, old, rows[:old.Entries]) ||
		!distinctWriters(rows, company, owners) {
		return false
	}
	row := rows[old.Entries]
	ev, _ := row["evidence"].(entry.Entry)
	app, _ := ev["app"].(entry.Entry)
	svc, _ := row["service"].(entry.Entry)
	stamp, err := time.Parse(time.RFC3339Nano, entry.Str(row["recorded_at"]))
	if err != nil || stamp.Unix() > b.VerifiedAt || stamp.Unix() < b.VerifiedAt-180 {
		return false
	}
	appHash, _ := jcs.Hash(app)
	keysHash, _ := jcs.Hash(ev["signing_keys"])
	checks[from], checks[to] = old.Manifest, next.Manifest
	return row["kind"] == "attestation" && row["role"] == "service" && row["action"] == "service identity" &&
		row["outcome"] == "success" && row["operation"] == "attest" && row["system"] == "company log" && row["via"] == "dstack" &&
		row["prev_entry_sha256"] == old.Head && row["refers_to"] == nil && row["input"] == nil && row["output"] == nil && row["model_call"] == nil &&
		svc["version"] == p.Version && app["in_tee"] == true && app["error"] == nil && entry.Str(app["app_id"]) != "" && entry.Str(app["compose_hash"]) != "" &&
		svc["app_id"] == app["app_id"] && svc["compose_hash"] == app["compose_hash"] && appHash == id.App && keysHash == id.Keys &&
		ev["quote_format"] == "dstack.attest.v1" && strings.TrimSpace(entry.Str(ev["quote"])) != "" &&
		ev["quote_error"] == nil && e.Digest(entry.Str(ev["quote_report_data"]))
}

// VerifyChain has already checked each signature against the current
// attestation. Compare key bytes, never labels or SSH comments.
func distinctWriters(rows []entry.Entry, company string, owners map[string]string) bool {
	for i, row := range rows {
		if row["kind"] != "attestation" {
			continue
		}
		ev, _ := row["evidence"].(entry.Entry)
		keys, _ := ev["signing_keys"].([]any)
		if ev["signing_keys"] == nil && i > 0 && i < len(rows)-1 {
			continue
		}
		sigs, _ := row["signatures"].([]any)
		if len(keys) != len(signing.Algs) || len(sigs) != len(keys) {
			return false
		}
		owner := company
		if i == len(rows)-1 {
			owner += "/successor"
		}
		for n, alg := range signing.Algs {
			k, _ := keys[n].(entry.Entry)
			sig, _ := sigs[n].(entry.Entry)
			pub := entry.Str(k["public_key"])
			if k["alg"] != alg || sig["alg"] != alg || sig["public_key"] != pub {
				return false
			}
			var key []byte
			var err error
			if alg == signing.Ed25519 {
				key, err = signing.ParsePublicKeyLine(pub)
			} else {
				key, err = base64.StdEncoding.DecodeString(pub)
			}
			if err != nil || owners[string(key)] != "" && owners[string(key)] != owner {
				return false
			}
			owners[string(key)] = owner
		}
	}
	return true
}

// Portable reconciliation record. A local outcome (even success) cannot
// substitute for a separately attested receipt when transferring work.
type register struct {
	Principal   string     `json:"principal"`
	Head        string     `json:"last_entry_sha256"`
	Next        int        `json:"next_seq"`
	Revoked     bool       `json:"old_signers_revoked"`
	Enabled     bool       `json:"launch_enabled"`
	Rechecked   bool       `json:"grants_rechecked"`
	Charter     string     `json:"charter_sha256"`
	Grants      string     `json:"grants_sha256"`
	Assets      string     `json:"assets_sha256"`
	Holds       string     `json:"holds_sha256"`
	Obligations string     `json:"obligations_sha256"`
	Adoption    string     `json:"adoption_sha256"`
	Pending     []heldWork `json:"pending"`
}
type heldWork struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Intent string `json:"intent_sha256"`
}

func retained(raw []byte, company, charter string, old inventory, rows []entry.Entry) bool {
	var r register
	if e.Decode(raw, &r) != nil || r.Principal != company || r.Head != old.Head || r.Next != old.Entries || r.Charter != charter ||
		!r.Revoked || r.Enabled || !r.Rechecked || !e.Digest(r.Grants) || !e.Digest(r.Assets) || !e.Digest(r.Holds) ||
		!e.Digest(r.Obligations) || !e.Digest(r.Adoption) || r.Pending == nil {
		return false
	}
	held := map[string]string{}
	for _, item := range r.Pending {
		if !e.ID(item.ID) || held[item.ID] != "" || item.Status != "held" || !e.Digest(item.Intent) {
			return false
		}
		held[item.ID] = item.Intent
	}
	reservations := map[int]string{}
	seen := map[string]bool{}
	for i, row := range rows {
		if row["system"] != "operations" {
			continue
		}
		switch row["action"] {
		case "reserve":
			input, _ := row["input"].(entry.Entry)
			id := entry.Str(input["id"])
			if !e.Digest(id) || seen[id] || input["company"] != company || row["kind"] != "intent" {
				return false
			}
			reservations[i] = id
			seen[id] = true
		case "receipt":
			ref, _ := row["refers_to"].(entry.Entry)
			seq, ok := entry.Int(ref["seq"])
			out, _ := row["output"].(entry.Entry)
			if !ok || reservations[seq] == "" || reservations[seq] != out["id"] || row["kind"] != "attestation" ||
				row["outcome"] != "success" || ref["relation"] != "follows" || out["stage"] != "independent_receipt" ||
				!e.Digest(entry.Str(out["receipt_sha256"])) || !e.Digest(entry.Str(out["proof_sha256"])) {
				return false
			}
			delete(reservations, seq)
		case "refusal", "outcome":
		default:
			return false
		}
	}
	for seq, id := range reservations {
		if held[id] != rows[seq]["entry_sha256"] {
			return false
		}
	}
	return true
}
