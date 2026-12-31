package jcs

import (
	"math"
	"strings"
	"testing"
)

// Number vectors from RFC 8785 Appendix B (IEEE 754 bit patterns and their canonical form).
func TestNumbersRFC8785AppendixB(t *testing.T) {
	cases := []struct {
		bits uint64
		want string
	}{
		{0x0000000000000000, "0"},
		{0x8000000000000000, "0"},
		{0x0000000000000001, "5e-324"},
		{0x8000000000000001, "-5e-324"},
		{0x7fefffffffffffff, "1.7976931348623157e+308"},
		{0xffefffffffffffff, "-1.7976931348623157e+308"},
		{0x4340000000000000, "9007199254740992"},
		{0xc340000000000000, "-9007199254740992"},
		{0x4430000000000000, "295147905179352830000"},
		{0x44b52d02c7e14af5, "9.999999999999997e+22"},
		{0x44b52d02c7e14af6, "1e+23"},
		{0x44b52d02c7e14af7, "1.0000000000000001e+23"},
		{0x444b1ae4d6e2ef4e, "999999999999999700000"},
		{0x444b1ae4d6e2ef4f, "999999999999999900000"},
		{0x444b1ae4d6e2ef50, "1e+21"},
		{0x3eb0c6f7a0b5ed8c, "9.999999999999997e-7"},
		{0x3eb0c6f7a0b5ed8d, "0.000001"},
		{0x41b3de4355555553, "333333333.3333332"},
		{0x41b3de4355555554, "333333333.33333325"},
		{0x41b3de4355555555, "333333333.3333333"},
		{0x41b3de4355555556, "333333333.3333334"},
		{0x41b3de4355555557, "333333333.33333343"},
		{0xbecbf647612f3696, "-0.0000033333333333333333"},
		{0x43143ff3c1cb0959, "1424953923781206.2"},
	}
	for _, c := range cases {
		got, err := FormatNumber(math.Float64frombits(c.bits))
		if err != nil || got != c.want {
			t.Errorf("%016x: got %q %v, want %q", c.bits, got, err, c.want)
		}
	}
	for _, bad := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		if _, err := FormatNumber(bad); err == nil {
			t.Errorf("%v: want error", bad)
		}
	}
}

// The examples from RFC 8785 sections 3.2.2 and 3.2.3.
func TestRFC8785Examples(t *testing.T) {
	in := `{
  "numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
  "string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/",
  "literals": [null, true, false]
}`
	want := `{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}`
	got, err := Canonicalize([]byte(in))
	if err != nil || string(got) != want {
		t.Fatalf("got %s %v\nwant %s", got, err, want)
	}

	sorting := `{"\u20ac":"Euro Sign","\r":"Carriage Return","\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One",` +
		`"\ud83d\ude00":"Emoji: Grinning Face","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis"}`
	want = "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u0080\":\"Control\",\"ö\":\"Latin Small Letter O With Diaeresis\"," +
		"\"€\":\"Euro Sign\",\"😀\":\"Emoji: Grinning Face\",\"\ufb33\":\"Hebrew Letter Dalet With Dagesh\"}"
	got, err = Canonicalize([]byte(sorting))
	if err != nil || string(got) != want {
		t.Fatalf("sorting: got %s %v\nwant %s", got, err, want)
	}
}

func TestNoHTMLEscapingAndRejects(t *testing.T) {
	got, err := Marshal(map[string]any{"a": "<&>\u2028", "b": 1, "c": 0.1})
	if err != nil || string(got) != "{\"a\":\"<&>\u2028\",\"b\":1,\"c\":0.1}" {
		t.Fatalf("got %s %v", got, err)
	}
	for _, bad := range []string{`{"a":1,"a":2}`, `{"a":1} x`, `[1,`} {
		if _, err := Canonicalize([]byte(bad)); err == nil {
			t.Errorf("%s: want error", bad)
		}
	}
}

func TestExactRejectsLossyInput(t *testing.T) {
	for _, b := range []string{`{"v":"\ud840"}`, `{"v":9007199254740993}`, `{"v":"\udc01"}`} {
		var out map[string]any
		if Exact([]byte(b), &out) == nil {
			t.Fatal("lossy value", b)
		}
	}
}

func TestDepthBudget(t *testing.T) {
	for _, depth := range []int{128, 129, 1000000} {
		_, err := Decode([]byte(strings.Repeat("[", depth) + "null" + strings.Repeat("]", depth)))
		if (err != nil) != (depth > 128) {
			t.Fatal(depth, err)
		}
	}
}
