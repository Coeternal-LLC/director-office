package office

import (
	"github.com/Coeternal-LLC/director-office/go/internal/entry"
	"reflect"
	"strconv"
	"testing"
	"time"
)

func yearRows() []entry.Entry {
	var rows []entry.Entry
	for day := 0; day < 365; day++ {
		id := "obligation-" + strconv.Itoa(day)
		start := len(rows)
		for _, stage := range []string{"pending", "adapter_report", "independent_receipt"} {
			i := len(rows)
			row := entry.Entry{"system": "operations", "entry_sha256": strconv.Itoa(i), "seq": float64(i), "action": "reserve", "input": entry.Entry{"id": id, "amount": 2500.0}, "evidence": entry.Entry{"expires": float64(86400*day + 60)}}
			if i > 0 {
				row["prev_entry_sha256"] = strconv.Itoa(i - 1)
			}
			if i > start {
				row["action"] = "outcome"
				if day%10 == 0 && i == start+1 {
					stage = "unknown"
				}
				if i == start+2 {
					row["action"] = "receipt"
				}
				row["output"] = entry.Entry{"id": id, "stage": stage}
				row["refers_to"] = entry.Entry{"seq": float64(start)}
			}
			rows = append(rows, row)
		}
	}
	return rows
}
func TestOperatingYearPrefixAndRecovery(t *testing.T) {
	rows := yearRows()
	var v operationView
	for i, r := range rows {
		v.add(r)
		v.add(r)
		now := time.Unix(int64(i/3)*86400, 0)
		if i%3 == 0 && v.check(now.Add(time.Minute)).Passed {
			t.Fatal("time-only expiry", i)
		}
		c := v.check(now)
		if c.Passed != (i%3 != 1) || !reflect.DeepEqual(c, operationReceipts(rows[:i+1], now)) {
			t.Fatal("update versus full replay", i, c)
		}
		if i%97 == 0 {
			v = operationView{}
			for _, old := range rows[:i+1] {
				v.add(old)
			}
		}
	}
	if len(v.attempts) != 365 {
		t.Fatal("merged equal amounts")
	}
	if operationReceipts(append([]entry.Entry{rows[0]}, rows[2:]...), time.Now()).Passed {
		t.Fatal("accepted gap")
	}
	rows[3]["input"] = rows[0]["input"]
	if operationReceipts(rows, time.Now()).Passed {
		t.Fatal("duplicate obligation")
	}
}
func BenchmarkOperatingYear(b *testing.B) {
	rows := yearRows()
	var v operationView
	for _, r := range rows {
		v.add(r)
	}
	now := time.Unix(365*86400, 0)
	b.Run("view", func(b *testing.B) {
		for b.Loop() {
			v.check(now)
		}
	})
	b.Run("rebuild", func(b *testing.B) {
		for b.Loop() {
			operationReceipts(rows, now)
		}
	})
}
