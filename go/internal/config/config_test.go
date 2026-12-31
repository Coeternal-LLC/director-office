package config

import "testing"

func TestParseCallers(t *testing.T) {
	h := "2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b" // sha256("secret")
	m, err := parseCallers(`{"rachel":"` + h + `"}`)
	if err != nil || len(m) != 1 {
		t.Fatal(m, err)
	}
	for _, bad := range []string{`{"Rachel":"` + h + `"}`, `{"rachel":"abc"}`, `["x"]`, `{"a b":"` + h + `"}`} {
		if _, err := parseCallers(bad); err == nil {
			t.Errorf("%s: want error", bad)
		}
	}
	if m, err := parseCallers(""); err != nil || len(m) != 0 {
		t.Fatal(m, err)
	}
}
