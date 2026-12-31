package recordopcmd

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/record"
)

// Instruments an operator may attest as executed, by the charter's Lean name for each.
var instruments = map[string]string{
	"holding-current-agreement":      "(.agreement .holding .current)",
	"operating-current-agreement":    "(.agreement .operating .current)",
	"administrative-agent-agreement": ".agentCompanyAgreement",
}

// Each capacity the charter recognizes for signing today: the Lean entity, the
// schedule row naming it, the signatory's capacity, and the instruments its power rests on.
type role struct {
	lean, row, capacity string
	needs               []string
}

var roles = map[string]role{
	"holding": {".holding", "Holding Company", "sole member",
		[]string{"holding-current-agreement"}},
	"operating": {".operating", "Operating Company", "sole member of its sole member, Coeternal Creator LLC",
		[]string{"holding-current-agreement", "operating-current-agreement"}},
	"administrative-agent": {".agentCompany", "Administrative Agent", "member",
		[]string{"administrative-agent-agreement"}},
}

// schedule reads the charter's designation schedule table: capacity -> designated party.
func schedule(charter string) (map[string]string, string, error) {
	path := filepath.Join(charter, "docs", "Designation schedule.md")
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(b)
	rows := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		cells := strings.Split(strings.Trim(strings.TrimSpace(sc.Text()), "|"), "|")
		if len(cells) == 2 {
			rows[strings.TrimSpace(cells[0])] = strings.TrimSpace(cells[1])
		}
	}
	return rows, hex.EncodeToString(sum[:]), nil
}

func minute(t time.Time) int64 { return t.Unix() / 60 }

func leanString(s string) string { return strconv.Quote(s) }

// executedReceipts finds the operator's signed attestations that an instrument was executed.
func executedReceipts(all []entry.Entry, operator string) map[string]entry.Entry {
	found := map[string]entry.Entry{}
	for _, e := range record.Chains(all)[record.OperatorPrefix+operator] {
		ev, _ := e["evidence"].(map[string]any)
		id := entry.Str(ev["instrument"])
		if _, ok := instruments[id]; !ok || e["kind"] != "attestation" || !record.SignedByOperator(all, e) {
			continue
		}
		found[id] = e
	}
	return found
}

// certify writes a Lean certificate that the operator may sign for the entity now, and has
// the Lean kernel check it inside the charter checkout. It returns the certificate source.
func certify(all []entry.Entry, charter, operator, key, entity string, now time.Time) (string, error) {
	r, ok := roles[entity]
	if !ok {
		return "", fmt.Errorf("-as must be holding, operating or administrative-agent")
	}
	rows, scheduleHash, err := schedule(charter)
	if err != nil {
		return "", err
	}
	designated := strings.EqualFold(rows["Founding Member"], operator)
	keys, problems := record.ActiveKeys(all, operator, now)
	if len(problems) != 0 || !regexp.MustCompile(`^[a-zA-Z0-9._-]+$`).MatchString(operator) {
		return "", fmt.Errorf("invalid operator registry")
	}
	registered := false
	for _, k := range keys {
		if k.PublicKey == key {
			registered = true
		}
	}
	var b strings.Builder
	at := minute(now)
	fmt.Fprintf(&b, "import Charter.Signing\nopen Legislation Charter Charter.Signing\n\n")
	fmt.Fprintf(&b, "/- Signing certificate for %s as %s, %s. -/\n", operator, r.row, now.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "def receipts : List (Entry Q Unit) := [\n")
	fmt.Fprintf(&b, "  receipt %d (.designation %s .foundingMember) %t %s,\n", at-1, leanString(operator), designated,
		leanString("designation schedule sha256 "+scheduleHash))
	fmt.Fprintf(&b, "  receipt %d (.operatorKey %s %s .registered) %t %s", at-1, leanString(operator), leanString(key),
		registered, leanString("company record registry"))
	have := executedReceipts(all, operator)
	for _, id := range r.needs {
		e, ok := have[id]
		if !ok {
			continue
		}
		t, _ := record.Time(e)
		fmt.Fprintf(&b, ",\n  receipt %d (.instrument %s .executedText) true %s", minute(t), instruments[id],
			leanString("company record entry "+entry.Str(e["entry_sha256"])))
	}
	fmt.Fprintf(&b, "]\n\ntheorem signingCertificate : Established (records receipts) (viewAt %d)\n", at)
	fmt.Fprintf(&b, "    (signingAuthority %s 0 %s %s) := by\n  unfold Established; decide +kernel\n", r.lean,
		leanString(operator), leanString(key))
	src := b.String()
	if !designated || !registered {
		return "", fmt.Errorf("missing designation or active key")
	}

	dir, err := os.MkdirTemp("", "certificate")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, "Certificate.lean")
	if err := os.WriteFile(file, []byte(src), 0o644); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	// A clean Git checkout can still contain imports built for an older revision.
	build := exec.CommandContext(ctx, "lake", "build", "Charter.Signing")
	build.Dir = charter
	if err := build.Run(); err != nil {
		return "", fmt.Errorf("build Charter.Signing: %w", err)
	}
	cmd := exec.CommandContext(ctx, "lake", "env", "lean", file)
	cmd.Dir = charter
	if out, err := cmd.CombinedOutput(); err != nil {
		var missing []string
		if !designated {
			missing = append(missing, "the designation schedule does not name "+operator+" as the Founding Member")
		}
		if !registered {
			missing = append(missing, "the key is not registered to "+operator+" now")
		}
		for _, id := range r.needs {
			if _, ok := have[id]; !ok {
				missing = append(missing, "no signed attestation that "+id+" was executed")
			}
		}
		return "", fmt.Errorf("no certificate: the charter does not establish that %s may sign as the %s\n  %s\n%s",
			operator, r.row, strings.Join(missing, "\n  "), strings.TrimSpace(string(out)))
	}
	return src, nil
}

func attestInstrument(dir, name, id string, seq int) error {
	if _, ok := instruments[id]; !ok {
		return fmt.Errorf("-instrument must be one of holding-current-agreement, operating-current-agreement, administrative-agent-agreement")
	}
	all, err := record.Load(dir)
	if err != nil {
		return err
	}
	var target entry.Entry
	for _, e := range record.Chains(all)[record.OperatorPrefix+name] {
		if int(e["seq"].(float64)) == seq {
			target = e
		}
	}
	if target == nil {
		return fmt.Errorf("no entry %d in operator/%s", seq, name)
	}
	return newEntry(dir, name, entry.Entry{"kind": "attestation", "operation": "attest",
		"action": fmt.Sprintf("attested that the %s was executed, as entry %d records", strings.ReplaceAll(id, "-", " "), seq),
		"system": "governance", "evidence": map[string]any{"instrument": id,
			"attests": map[string]any{"seq": target["seq"], "entry_sha256": target["entry_sha256"]}}})
}

// CheckAdoption runs only locally generated statements. A certificate in a
// record is untrusted data, even when its accompanying digest matches.
func CheckAdoption(es []entry.Entry, e entry.Entry, ad map[string]any, charter string) error {
	actor := entry.Str(e["operator"])
	key := entry.Str(ad["key"])
	signed := false
	for _, sig := range record.Sigs(e) {
		if sig.PublicKey == key {
			signed = true
		}
	}
	if !signed || !record.SignedByOperator(es, e) {
		return fmt.Errorf("adoption lacks its claimed operator signature")
	}
	cert, _ := ad["certificate"].(map[string]any)
	source := entry.Str(cert["lean"])
	comment := regexp.MustCompile(`(?m)^/- Signing certificate for [^,]+, ([^ ]+) -/$`).FindStringSubmatch(source)
	if comment == nil {
		return fmt.Errorf("missing certificate time")
	}
	at, err := time.Parse(time.RFC3339, comment[1])
	written, ok := time.Parse(time.RFC3339Nano, entry.Str(e["recorded_at"]))
	if err != nil || ok != nil || written.Before(at) || written.Sub(at) > 10*time.Minute+time.Second {
		return fmt.Errorf("invalid certificate time")
	}
	var prior []entry.Entry
	for _, row := range es {
		t, err := time.Parse(time.RFC3339Nano, entry.Str(row["recorded_at"]))
		if err == nil && t.Before(at.Add(time.Second)) {
			prior = append(prior, row)
		}
	}
	rows, _, err := schedule(charter)
	if err != nil {
		return err
	}
	for role, r := range roles {
		if ad["role"] != r.row || ad["capacity"] != r.capacity || ad["entity"] != rows[r.row] || rows[r.row] == "" {
			continue
		}
		src, err := certify(prior, charter, actor, key, role, at)
		if err != nil {
			return err
		}
		d := sha256.Sum256([]byte(src))
		if src != source || hex.EncodeToString(d[:]) != cert["sha256"] {
			return fmt.Errorf("certificate differs from reconstructed statement")
		}
		return nil
	}
	return fmt.Errorf("unrecognized adoption capacity")
}
