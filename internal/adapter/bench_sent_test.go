package adapter

import (
	"testing"
	"time"
)

// BenchmarkAddSent measures the whole path of a line that is sent on: the
// clock moves 10 ms a line, so the route's bucket never empties. The "old"
// line has the fields of round 15d; the "full" line the new ones too.
func BenchmarkAddSent(b *testing.B) {
	for name, line := range map[string]string{
		"old":  `{"id":"r-1","s":200,"d":0.012,"i":400,"o":5000,"b":"s1","t":1.5,"m":"GET","h":"a.example","p":"/x?y=1","c":"1.2.3.4","r":"abc","z":"1"}`,
		"full": `{"id":"r-1","s":200,"d":0.012,"i":400,"o":5000,"b":"s1","n":"","t":1700000000.123,"m":"GET","h":"a.example","c":"1.2.3.4","r":"0123456789abcdef0123456789abcdef","u":"0.011","ua":"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36","rf":"https://www.example.org","p":"/products/list/page","z":"1"}`,
	} {
		b.Run(name, func(b *testing.B) {
			r := testReporter()
			t0 := time.Unix(1000, 0)
			r.meter.now = func() time.Time { t0 = t0.Add(10 * time.Millisecond); return t0 }
			dg := []byte(line)
			b.ReportAllocs()
			for b.Loop() {
				r.add(dg)
				r.pend, r.pendBytes = r.pend[:0], 0
			}
		})
	}
}
