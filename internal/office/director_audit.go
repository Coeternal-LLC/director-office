package office

import (
	"fmt"

	"github.com/Coeternal-LLC/director-office/internal/entry"
	"github.com/Coeternal-LLC/director-office/internal/tools"
)

// The Director's audit tools. read_audits and read_audit read the log like the other read tools.
// request_audit is the one Director tool that adds to the log: it runs an audit now, inside the
// decision, and returns the findings. It changes nothing outside the office and moves no money
// beyond the auditor's model call, and the office caps it at DirectorAuditsPerDay. Its log entries
// carry operation "run"; the audit's own entries are the auditor's, as with any audit.

func (o *Office) auditTools(decisionSeq int) []directorTool {
	names := CheckNames()
	return []directorTool{
		{spec: tools.Spec{Name: "read_audits", Operation: "read",
			Description: "List the auditor's audits, newest first: who asked, the period, how many checks failed, " +
				"and the auditor's overall verdict (clean, concerns or serious). Read one in full with read_audit.",
			Params: map[string]any{"limit": tools.Integer("at most this many audits, 1 to 20 (default 5)")}},
			run: func(a map[string]any) (any, error) {
				n, ok := tools.Int(a, "limit")
				if !ok || n < 1 || n > 20 {
					n = 5
				}
				return ListAudits(o.Store.All(), int(n)), nil
			}},
		{spec: tools.Spec{Name: "read_audit", Operation: "read",
			Description: "Read one audit in full: every check with the seqs it found, and the auditor's findings. " +
				"seq may be the audit's checks entry or its findings entry.",
			Params: map[string]any{"seq": tools.Integer("the audit's checks_seq or result_seq")}, Required: []string{"seq"}},
			run: func(a map[string]any) (any, error) {
				seq, ok := tools.Int(a, "seq")
				if !ok {
					return nil, fmt.Errorf("seq is required")
				}
				return ReadAudit(o.Store.All(), int(seq))
			}},
		{spec: tools.Spec{Name: "request_audit", Operation: "run",
			Description: fmt.Sprintf("Have the auditor audit the company now and wait for its findings (up to a few "+
				"minutes). The office first runs its reconciliation checks over the period, then the auditor reads them "+
				"and answers your question. Every field is optional: by default the period is everything since the last "+
				"routine audit and every check runs. At most %d requests in 24 hours. The checks are: %q.",
				DirectorAuditsPerDay, names),
			Params: map[string]any{
				"from_seq": tools.Integer("first seq in the period"),
				"to_seq":   tools.Integer("last seq in the period"),
				"checks":   map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": anySlice(names)}, "description": "only these checks"},
				"focus":    tools.String(fmt.Sprintf("a question for the auditor, at most %d characters", FocusLimit))}},
			run: func(a map[string]any) (any, error) {
				req := AuditRequest{DecisionSeq: &decisionSeq}
				if v, ok := tools.Int(a, "from_seq"); ok {
					n := int(v)
					req.FromSeq = &n
				}
				if v, ok := tools.Int(a, "to_seq"); ok {
					n := int(v)
					req.ToSeq = &n
				}
				if cs, ok := a["checks"].([]any); ok {
					for _, c := range cs {
						s, ok := c.(string)
						if !ok {
							return nil, fmt.Errorf("checks must be names")
						}
						req.Checks = append(req.Checks, s)
					}
				}
				req.Focus, _ = a["focus"].(string)
				// The decision holds the office's lock, so the audit writes without taking it again.
				_, result, err := o.audit("director", o.Auditor, req, o.Store.All(), o.appendEntry)
				if err != nil {
					return nil, err
				}
				seq, _ := entry.Int(result["seq"])
				return ReadAudit(o.Store.All(), seq)
			}},
	}
}

func anySlice(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}
