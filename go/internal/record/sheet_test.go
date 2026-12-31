package record

import (
	"strings"
	"testing"

	"github.com/Coeternal-LLC/director-office/go/internal/entry"
)

const sheetCSV = `Seq,Time,Time quality,Recorded at,Kind,Operation,Action,Operator,Agent,System,Via,Amount,Outcome,Basis,Refers to,Reference,Source,Source ID
1,2026-12-04T05:00:00-05:00,minute,2026-12-04T06:00:00-05:00,action,run,in the operator log already,Rachel,,test,test,,success,reported,,,conversation,
69,2026-12-04T05:01:00-05:00,second,2026-12-04T06:00:00-05:00,action,submit,filed a form; paid with card 1234,Rachel,,state,web,10 USD,success,observed,refers to 1,,email,
70,2026-12-04T05:02:00-05:00,minute,2026-12-04T06:00:00-05:00,event,suspend,the state suspended it,Rachel,,state,email,,other,observed,suspends 69,,email,
71,2026-12-04T05:03:00-05:00,minute,2026-12-04T06:00:00-05:00,action,send,emailed a fix,Rachel,,state,email,,success,observed,"refers to 70, 69",,email,
72,2026-12-04T05:04:00-05:00,estimated,2026-12-04T06:00:00-05:00,action,update,fixed it,Rachel,Claude,repo,git push,,success,observed,corrects 69,CART1; Spark 166452,email,Spark 166453
`

const reviewCSV = `Seq,Call,Action,Kind,Operation
69,"Edit, then attest",filed a form; paid with a personal card,,
70,Leave out,,,
71,Attest,,,
`

func TestImportSheet(t *testing.T) {
	rows, err := ReadSheet(strings.NewReader(sheetCSV))
	if err != nil {
		t.Fatal(err)
	}
	review, err := ReadSheetReview(strings.NewReader(reviewCSV))
	if err != nil {
		t.Fatal(err)
	}
	base, err := ImportOperatorV1([]entry.Entry{v1(0, nil), v1(1, nil)}, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	es, left, err := ImportSheet(rows, review, 69, 72, len(base), base[1]["entry_sha256"], map[int]int{0: 0, 1: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != 3 || len(left) != 1 || left[0] != 70 {
		t.Fatalf("imported %d, left %v", len(es), left)
	}
	all := append(base, es...)
	if p := Verify(all, false); len(p) != 0 {
		t.Fatal(p)
	}
	filed := es[0]
	if filed["operation"] != "publish" || filed["time_quality"] != "exact" || strings.Contains(filed["action"].(string), "1234") {
		t.Fatal(filed)
	}
	if im := filed["imported"].(map[string]any); im["edited"] != true || im["from"] != SheetSource || im["original_seq"] != 69.0 {
		t.Fatal(im)
	}
	if r := filed["refers_to"].(map[string]any); r["seq"] != 1.0 || r["relation"] != "follows" {
		t.Fatal(r)
	}
	// 71 referred first to the left-out 70: the reference goes, the verb maps.
	if es[1]["refers_to"] != nil || es[1]["operation"] != "share" {
		t.Fatal(es[1])
	}
	if r := es[2]["refers_to"].(map[string]any); r["seq"] != 2.0 || r["relation"] != "corrects" {
		t.Fatal(r)
	}
	if es[2]["reference"] != "CART1" || es[2]["source_id"] != nil || es[2]["imported"].(map[string]any)["edited"] != true {
		t.Fatal("mailbox references must be dropped and the row marked edited:", es[2])
	}
	if _, ok := es[1]["imported"].(map[string]any)["edited"]; ok {
		t.Fatal("unedited row marked edited")
	}

	// A row no machine recorded and no reviewer kept cannot slip in: an event fails the vocabulary.
	if _, _, err := ImportSheet(rows, map[int]SheetReview{}, 69, 72, 2, base[1]["entry_sha256"], nil); err == nil {
		t.Fatal("an unreviewed event row must be refused")
	}
	if _, err := ReadSheetReview(strings.NewReader("Seq,Call\n69,Maybe\n")); err == nil {
		t.Fatal("an unknown call must be refused")
	}
}

func TestSheetEntityCapacity(t *testing.T) {
	csv := sheetCSV[:strings.Index(sheetCSV, "\n")] + ",Entity,Capacity\n" +
		"1,2026-12-04T05:00:00-05:00,minute,2026-12-04T06:00:00-05:00,action,run,in the operator log already,Rachel,,test,test,,success,reported,,,conversation,,,\n" +
		"69,2026-12-04T05:01:00-05:00,minute,2026-12-04T06:00:00-05:00,action,sign,signed the agreements,Rachel,,drive,docusign,,success,observed,,,email,,\"Coeternal Word LLC; Creator, spirit\",authorized person\n" +
		"70,2026-12-04T05:02:00-05:00,minute,2026-12-04T06:00:00-05:00,action,run,an older row with fewer cells,Rachel,,test,test,,success,observed,,,email,\n"
	rows, err := ReadSheet(strings.NewReader(csv))
	if err != nil {
		t.Fatal(err)
	}
	base, err := ImportOperatorV1([]entry.Entry{v1(0, nil), v1(1, nil)}, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	es, _, err := ImportSheet(rows, nil, 69, 70, len(base), base[1]["entry_sha256"], map[int]int{0: 0, 1: 1})
	if err != nil {
		t.Fatal(err)
	}
	got := es[0]["entity"].([]any)
	if len(got) != 3 || got[0] != "word" || got[1] != "creator" || got[2] != "spirit" || es[0]["capacity"] != "authorized person" {
		t.Fatal(es[0])
	}
	if _, ok := es[1]["entity"]; ok {
		t.Fatal("a row with no entity must not carry the field:", es[1])
	}
	bad := strings.Replace(csv, "Creator, spirit", "Acme", 1)
	rows, _ = ReadSheet(strings.NewReader(bad))
	if _, _, err := ImportSheet(rows, nil, 69, 70, len(base), base[1]["entry_sha256"], map[int]int{0: 0, 1: 1}); err == nil {
		t.Fatal("an unknown entity must be refused")
	}
}

// A second batch continues the chain after the first, and its rows can refer to the first's.
func TestSheetBatches(t *testing.T) {
	rows, err := ReadSheet(strings.NewReader(sheetCSV + `80,2026-12-05T05:00:00-05:00,minute,2026-12-05T06:00:00-05:00,action,update,fixed it again,Rachel,,repo,git push,,success,observed,corrects 72,,email,
81,2026-12-05T05:01:00-05:00,minute,2026-12-05T06:00:00-05:00,action,update,about a left-out row,Rachel,,repo,git push,,success,observed,refers to 70,,email,
`))
	if err != nil {
		t.Fatal(err)
	}
	review, err := ReadSheetReview(strings.NewReader(reviewCSV))
	if err != nil {
		t.Fatal(err)
	}
	ch, err := ImportOperatorV1([]entry.Entry{v1(0, nil), v1(1, nil)}, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if known, last := SheetProgress(ch); last != 1 || len(known) != 2 {
		t.Fatalf("before the Sheet: last %d, known %v", last, known)
	}
	for _, batch := range [][2]int{{69, 72}, {73, 81}} {
		known, _ := SheetProgress(ch)
		es, _, err := ImportSheet(rows, review, batch[0], batch[1], len(ch), ch[len(ch)-1]["entry_sha256"], known)
		if err != nil {
			t.Fatal(err)
		}
		ch = append(ch, es...)
	}
	if p := Verify(ch, false); len(p) != 0 {
		t.Fatal(p)
	}
	known, last := SheetProgress(ch)
	if last != 81 || len(ch) != 7 {
		t.Fatalf("last %d, %d entries", last, len(ch))
	}
	if _, in := known[70]; in {
		t.Fatal("the left-out row 70 counts as imported")
	}
	if r := ch[known[80]]["refers_to"].(map[string]any); r["seq"] != float64(known[72]) || r["relation"] != "corrects" {
		t.Fatal(r)
	}
	if ch[known[81]]["refers_to"] != nil {
		t.Fatal("kept a reference to a left-out row")
	}
}
