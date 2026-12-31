package private

import (
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"github.com/Coeternal-LLC/director-office/go/internal/jcs"
)

// rachel is the reading key Rachel registered on Dec 5 2026 (public half only).
const rachel = "age1pq1d2j4yv9uxreh396ls9faujpn6ga554x4989tn9r7m9a8e4jjjhqev6h9yp85y6k0ffz9gpt9p32zefv8nzcv2tgzs5ulcgr2dqcpltgmrfjpsa5nawjqrycdpyehu6frrggsxnfm69p5sczcvvt94ssgku2uzxh4tstt25jam8stffx4dcelves5ddsjx599h5rmn0mkpel84xag9jc5h9jglpgq0sgjkxztnx84cvk6rjq9yhrp0y5snjvjc227aduvxlputsn4xjn49s4entth4zz0mcntaqz2fnrjer6ecqa7dj4uyue8t86g089z9dh9z2cw6sd0e9m4p79jy03f48qzygv2a9u8asqdq2sr2eyyd7px0zlv2wfc2f4j3ufxrp4y48y9tdhf43s5s455grzpkj4ntrkkzpck2y2a7tywdw5kl45rdha9q60rryay0edvet2jsaw34cemvrs3xmp5ks9zshatmd3sytrjj3tv4sq4k4flf4avgkqkr8sap3lagpnzk37xezcqjzk8353jppyylf3ew7vw5z96vrhen4lu5nj65xj26k98fd6m82lrd2lzsx2jasek55t8redc7pjekylc8rppxgvxm9tevtdpuu5grmd826g5sszvqzj3qxp2uhxhf8ad43fzgf598v9fnsvj49g9st6spy0drszlqsrq2egyl9y4zutmvak45682lsals84zr2mt3g7sgtzf2gqhkzps2a5e4332kc3f98hpus3lq6uad2uujnk6gtrh0jhxvwctg5qlr0yz4hqzfa7vxh7nskhxvst2zykfe4d5y9kvgf47pxmenhq7yp2mdndqsljqjrvq8pyzcgz0erdnujt68fvm4q68lr9c22yjx7gvucvm5pteyz2eq2ty6hzplgj88pvtkx5p2xw40jt3evqwpxwv7279sz3yvguh5k6ag2z0v7t24xjfnthvnwqydsc52jdtvaymh62p45z2339qr95mt6gd02nxe2pf308ev5h8ws96hjvxtjvszdejw6n5sut5w8pundxzvjxt5v9vjamttfu72zzc3sjmehuvvsr50ykx5xszqk7jgznuqqur6ddn0sjj2v072aqgz2shw04macfytlwpq5yucal0p5s2rxwzem764d8h4v8pvkswl9dfjssudvg343xswgpj7qjp0f4ghy2v8ng6qzymwrku279jc4dh3jdffmtc8dpuxjp408p6j3rufku25dl65rj2jxfef8r257v24gykgs0jscx9hs89kwu5m6c3gt2vv67jyvkjytk4zv0y9zxxjnfenlqhpu3thzwv3gk0wk9y0s649mwmeg5wzssduvrmr34pquu54nvv50zhfweyk4vf4sjgwzymcsdh83pxvncacp4xqp2rthejdcrnpusswwdgqaw9sx28z0z22p3q3dkmxmsncx0mrxx88gumjcjzjz03kmp8tx797ksdend456lgvn7vrzgnuem63jgr9wa4jslgdc2etfhqasnmrqn5uv3m7xmqnc25tw6ad2gjuz2jwtmcy4zh45wzvjnlx7fj00q6eu69gvpuegj2wsyfn36f8aszuhjmgy7sqgr6f029wxvsf4x8zjpg0yyhy7rxyzrlv3w68jzpype6qukxrlwwyy4pw5q9zc4mzq9fp6yjhxvprpssja26273paeugzzjj0kkdyu5ssrqrc5r2zj39ttzkqprd3r96l9qhh93r99ghzv0u28y8kfry8zn5kya0rwdg4kap0ggjzfl4gdd406zec6r40wdvjneh5lu44jsv5kgpjva9v08ns4pndslc6awltqgdg4d08xhvucg28ztsttazazm265c4csz02nw9gxjymhvrjxladztdlrdteufd96q2epjnjt0u0qvmxq5v2923kuevs6jk2se29uyr0g75"

func TestRecipients(t *testing.T) {
	rs, names, err := ParseRecipients("# readers\n" + rachel + "\n\n")
	if err != nil || len(rs) != 1 || names[0] != rachel {
		t.Fatal(err, len(rs))
	}
	if _, _, err := ParseRecipients("age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"); err == nil {
		t.Fatal("a classical X25519 recipient must be refused")
	}
	if _, _, err := ParseRecipients("# nobody\n"); err == nil {
		t.Fatal("an empty recipients file must be refused")
	}
}

func TestCommitAndFileRoundTrip(t *testing.T) {
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	rs, _, _ := ParseRecipients(rachel + "\n" + id.Recipient().String())
	marker, opening, err := Commit(map[string]any{"name": "Ada Buyer", "inscription": "for my sister"})
	if err != nil || CheckOpening(opening) != nil {
		t.Fatal(err)
	}
	if strings.Contains(jcsString(t, marker), "Ada") {
		t.Fatal("the marker must not carry the value")
	}
	m2, _, _ := Commit(map[string]any{"name": "Ada Buyer", "inscription": "for my sister"})
	if m2["commitment"] == marker["commitment"] {
		t.Fatal("commitments to the same value must differ (fresh salt)")
	}
	body := map[string]any{"model": "m", "messages": []any{"secret customer text"}}
	h, _ := jcs.Hash(body)
	e := entry.Entry{"seq": 7.0, "entry_sha256": "abc", "output": map[string]any{"result": marker},
		"model_call": map[string]any{"request_sha256": h}}
	ct, err := Seal(File("company", e, &Part{Openings: []map[string]any{opening}, RequestBody: body}), rs)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(ct), "-----BEGIN AGE ENCRYPTED FILE-----") || strings.Contains(string(ct), "Ada") {
		t.Fatal("ciphertext should be armored and opaque")
	}
	f, err := Open(ct, id)
	if err != nil {
		t.Fatal(err)
	}
	if p := Check(f, e); len(p) != 0 {
		t.Fatal(p)
	}
	// a file missing an opening, or swapped onto another entry, fails
	f["openings"] = []any{}
	if p := Check(f, e); len(p) == 0 {
		t.Fatal("a missing opening must be reported")
	}
	other := entry.Entry{"seq": 8.0, "entry_sha256": "def"}
	if p := Check(f, other); len(p) == 0 {
		t.Fatal("a file for another entry must be refused")
	}
	if _, err := Open(ct, mustIdentity(t)); err == nil {
		t.Fatal("a stranger's key must not open it")
	}
}

func TestGuard(t *testing.T) {
	var g Guard
	g.AddEnv([]string{"MODEL_API_KEY=sk-or-v1-0123456789abcdef", "TRIGGER_TOKENS_SHA256=claude:abcdefabcdefabcdef",
		"MODEL_NAME=qwen/qwen4-35b-a3b", "SHORT_KEY=abc"})
	g.AddBytes([]byte{0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef, 0x01, 0x02})
	in := map[string]any{"error": "401 for key sk-or-v1-0123456789abcdef",
		"list": []any{"seed deadbeefdeadbeef0102", "qwen/qwen4-35b-a3b"}, "hash": "claude:abcdefabcdefabcdef"}
	out, n := g.Clean(in)
	s := jcsString(t, out)
	if n != 2 || strings.Contains(s, "sk-or-v1") || strings.Contains(s, "deadbeef") {
		t.Fatalf("%d %s", n, s)
	}
	if !strings.Contains(s, "qwen/qwen4-35b-a3b") || !strings.Contains(s, "claude:abcdef") {
		t.Fatal("ordinary settings and token hashes are not secrets:", s)
	}
}

func mustIdentity(t *testing.T) age.Identity {
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func jcsString(t *testing.T, v any) string {
	b, err := jcs.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestShortEvidenceDigest(t *testing.T) {
	e := entry.Entry{"seq": 0, "entry_sha256": "x", "evidence": map[string]any{"fetches": []any{map[string]any{"response_sha256": "short"}}}}
	if p := Check(map[string]any{"schema": Schema, "seq": 0, "entry_sha256": "x"}, e); len(p) != 1 {
		t.Fatal(p)
	}
}
