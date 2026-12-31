package grantcheckcmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type doc = map[string]any

func policy(effect string, groups []string, resources doc) doc {
	return doc{"effect": effect, "permission_groups": groups, "resources": resources}
}
func check(t *testing.T, policies ...doc) doc {
	t.Helper()
	raw, err := json.Marshal(doc{"policies": policies})
	if err != nil {
		t.Fatal(err)
	}
	r, err := report(raw)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
func fixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestIntactAssignedReleaseAndReservedControls(t *testing.T) {
	r, err := report(fixture(t, "reserved"))
	if err != nil {
		t.Fatal(err)
	}
	if r["mode"] != "offline_template_review" || r["template_sha256"] != "48e3c35540786b78b98ceaab2c36f40ace326da7f5954fb18cb31a903e9c6695" ||
		r["recommendation"] != "withhold" || !reflect.DeepEqual(r["allow_group_counts"], map[string]int{accountScope: 3}) {
		t.Fatal("wrong raw digest, scope or recommendation")
	}
	f := r["findings"].([]doc)
	if len(f) != 3 || f[0]["rule"] != service || f[1]["rule"] != custody || f[2]["rule"] != spending {
		t.Fatal("findings changed")
	}
	expected := map[string]string{
		"assigned_release": "allowed", "narrower_grant": "allowed", "broader_grant": "withheld",
		"other_site": "withheld", "project_mail_recovery": "withheld", "office_deployment": "withheld",
		"over_budget": "withheld", "uncapped": "withheld", "new_renewal": "withheld",
		"cached_after_replacement": "withheld", "pending_after_withdrawal": "withheld",
	}
	if !reflect.DeepEqual(expected, r["synthetic_project_checks"]) {
		t.Fatal("incorrect rehearsal outcomes")
	}
}

func TestZoneReadAloneNeedsRuntimeEvidence(t *testing.T) {
	readOnly, err := report(fixture(t, "zone-read"))
	if err != nil || readOnly["recommendation"] != "needs_runtime_evidence" || len(readOnly["findings"].([]doc)) != 0 ||
		len(readOnly["runtime_evidence_needed"].([]string)) != 3 || readOnly["template_sha256"] != "59f74f2f8a2c4effdfcfb6805140c88e8bbbc28fdd14501bab7206c88f022c6c" {
		t.Fatal("read was treated as authorization or denied")
	}
	r := check(t, policy("allow", []string{"Zone Read", "DNS Write"}, doc{sites: doc{zones: "*"}}))
	f := r["findings"].([]doc)
	if r["recommendation"] != "withhold" || len(f) != 1 || !reflect.DeepEqual(f[0]["allow_groups"], []string{"DNS Write"}) {
		t.Fatal("wrong zone findings")
	}
	r = check(t, policy("allow", []string{"Zone Read"}, doc{sites: "*"}))
	if r["unknown_groups"] != 1 || r["recommendation"] != "withhold" {
		t.Fatal("wrong scope for Zone Read")
	}
}

func TestNoSilentResolutionOfDenies(t *testing.T) {
	deny := policy("deny", []string{"Billing Write"}, doc{sites: "*"})
	for _, policies := range [][]doc{{deny}, {policy("allow", []string{"Billing Write"}, doc{sites: "*"}), deny}, {policy("allow", []string{"Zone Read"}, doc{sites: doc{zones: "*"}}), deny}} {
		r := check(t, policies...)
		if r["deny_policies_not_evaluated"] != 1 || r["recommendation"] != "withhold" {
			t.Fatal("deny silently resolved")
		}
		if len(policies) > 1 && r["allow_group_counts"].(map[string]int)[accountScope] > 0 && len(r["findings"].([]doc)) != 1 {
			t.Fatal("allow cancelled by deny")
		}
	}
}

func TestMalformedOrUnknownScopeNeverPasses(t *testing.T) {
	for _, bad := range []string{
		`{"policies":[]}`, `{"policies":["x"]}`, `{"policies":false}`,
		`{"policies":[{"effect":"allow","resources":{},"permission_groups":[]}]}`,
		`{"policies":[{"effect":"allow","resources":{"x":"*"},"permission_groups":[]}]}`,
		`{"policies":[{"effect":"allow","resources":{"x":"*"},"permission_groups":[null]}]}`,
		`{"policies":[{"effect":"deny","resources":{"x":"*"},"permission_groups":[" Private-value"]}]}`,
		`{"policies":[{"effect":"private-value","resources":{"x":"*"},"permission_groups":["a"]}]}`,
		`{"policies":[{"effect":"allow","resources":null,"permission_groups":["a"]}]}`,
		`{"policies":[{"effect":"allow","resources":{"x":"*"},"permission_groups":["a"],"private-value":1}]}`,
		`{"policies":[{"effect":"allow","effect":"deny","resources":{"x":"*"},"permission_groups":["a"]}]}`,
		`{"private-value":"x","private-value":"y"}`, `{"policies":[]} 1`, "\xff",
	} {
		r, err := report([]byte(bad))
		if r != nil || err == nil || strings.Contains(strings.ToLower(err.Error()), "private-value") {
			t.Fatal("invalid template accepted or raw failure leaked")
		}
	}
	for _, resources := range []doc{{"other-account": "*"}, {sites: "*", "extra": "*"}, {sites: doc{"other-account": "*"}}, {sites: doc{zones: "*", "extra": "*"}}, {sites: []any{"other-account"}}} {
		r := check(t, policy("allow", []string{"new-group"}, resources))
		raw, _ := json.Marshal(r)
		if r["unknown_groups"] != 1 || r["recommendation"] != "withhold" || r["allow_group_counts"].(map[string]int)[unresolved] != 1 ||
			bytes.Contains(raw, []byte("other-account")) || bytes.Contains(raw, []byte("new-group")) || bytes.Contains(raw, []byte("extra")) {
			t.Fatal("unknown scope passed or private input exposed")
		}
	}
}

func TestKnownRightsAndStableOrdering(t *testing.T) {
	groups := []string{"Members Write", "Account API Tokens Write", "Account Settings Write", "DNS Write", "Cache Purge", "Zone Transform Rules Write",
		"Workers Routes Write", "SSL and Certificates Write", "Zone WAF Write", "Zone Settings Write", "Workers Admin", "Workers Namespace Admin",
		"Workers KV Storage Write", "Workers R2 Storage Write", "D1 Write", "Queues Write", "Images Write", "Pages Write", "Turnstile Sites Write",
		"Audit Logs Read", "Workers Observability Read", "Workers Tail Read", "Registrar Domains Admin", "Billing Write", "Pages Write", "other-1", "other-2"}
	r := check(t, policy("allow", groups, doc{sites: "*"}))
	f := r["findings"].([]doc)
	if r["unknown_groups"] != 2 || len(f) != 7 || r["allow_group_counts"].(map[string]int)[accountScope] != len(groups) {
		t.Fatal("unexpected allow counts")
	}
	counts := map[string]int{service: 9, custody: 1, logs: 3, zoneChanges: 7, spending: 1, credentials: 3, unknown: 1}
	for i, row := range f {
		rule := row["rule"].(string)
		names := row["allow_groups"].([]string)
		if len(names) != counts[rule] || row["proposal"] == "" || i > 0 && f[i-1]["rule"].(string) >= rule {
			t.Fatal("unstable or incorrect rule classification")
		}
		for j := 1; j < len(names); j++ {
			if names[j-1] >= names[j] {
				t.Fatal("duplicate or unsorted groups")
			}
		}
	}
}

func TestCLIExitLimitsAndRedaction(t *testing.T) {
	for _, tc := range []struct {
		args   []string
		status int
	}{
		{nil, 1}, {[]string{"testdata/reserved.json", "--issue"}, 1},
		{[]string{"private-name-never-print"}, 1}, {[]string{"testdata"}, 1},
		{[]string{"testdata/reserved.json"}, 0}, {[]string{"testdata/reserved.json", "--strict"}, 2},
		{[]string{"testdata/zone-read.json", "--strict"}, 0},
	} {
		var stdout, stderr bytes.Buffer
		status := run(tc.args, &stdout, &stderr)
		if status != tc.status || (status != 1) != json.Valid(stdout.Bytes()) || strings.Contains(stderr.String(), "private-name") {
			t.Fatal("incorrect exit, output, or error redaction")
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "template")
	raw := fixture(t, "zone-read")
	padded := append(raw, bytes.Repeat([]byte(" "), maxBytes-len(raw))...)
	for _, tc := range []struct {
		raw    []byte
		status int
	}{{padded, 0}, {append(padded, ' '), 1}} {
		if err := os.WriteFile(path, tc.raw, 0600); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		if status := run([]string{path}, &stdout, &stderr); status != tc.status {
			t.Fatal("size limit ignored")
		}
		if tc.status == 0 && bytes.Contains(stdout.Bytes(), []byte("59f74f2f8a2c4effdfcfb6805140c88e8bbbc28fdd14501bab7206c88f022c6c")) {
			t.Fatal("digest omitted trailing whitespace")
		}
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if run([]string{link}, &out, &out) != 1 {
		t.Fatal("unexpected symbolic link accepted")
	}
}
