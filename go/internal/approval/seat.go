package approval

import (
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

// Seat identifies one appointment under the Director's current parameters.
// Changing any grant or limit invalidates the old independent confirmation.
func Seat(rows []entry.Entry, role string) (model, key string) {
	p, ok, err := InForce(rows)
	if !ok || err != nil {
		return "", ""
	}
	manager, auditor := entry.Str(p.Manager["model"]), entry.Str(p.Audit["model"])
	switch role {
	case "manager":
		model = manager
	case "auditor":
		model = auditor
	default:
		return "", ""
	}
	h := entry.Str(rows[p.Seq]["entry_sha256"])
	if model == "" || manager == auditor || len(h) != 64 {
		return "", ""
	}
	key, _ = jcs.Hash([]string{"office-seat/v1", role, model, h})
	return model, key
}

// Only a completed appointment of this seat counts. A new parameters
// decision lacking the role ends the appointment immediately.
func Appointed(rows []entry.Entry, role string) bool {
	_, key := Seat(rows, role)
	if key == "" {
		return false
	}
	for i := len(rows) - 1; i >= 0; i-- {
		r := rows[i]
		if r["system"] != "operations" || r["kind"] != "result" || r["outcome"] != "success" {
			continue
		}
		ref, _ := r["refers_to"].(map[string]any)
		n, ok := entry.Int(ref["seq"])
		if !ok || n < 0 || n >= i {
			continue
		}
		in, _ := rows[n]["input"].(map[string]any)
		if rows[n]["system"] == "operations" && in["company"] == "creator" && in["operation"] == "appoint_"+role && in["id"] == key {
			return true
		}
	}
	return false
}
