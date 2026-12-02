package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/podos-org/podos-plugins/sdk"
)

func weightTable(ws ...int) sdk.ProxyTable {
	r := sdk.ProxyRoute{ID: "r1", Host: "a.example.test", Path: "/", MaxBodyBytes: 1 << 20, ResponseTimeoutSeconds: 60}
	for i, w := range ws {
		r.Backends = append(r.Backends, sdk.ProxyBackend{Addr: "10.0.0." + string(rune('1'+i)) + ":80", Weight: w})
	}
	return testTable([]sdk.ProxyHost{{Host: "a.example.test", TLS: "off"}}, []sdk.ProxyRoute{r})
}

func routeRecord(t *testing.T, tbl sdk.ProxyTable) string {
	t.Helper()
	w, _, _, err := wanted(tbl)
	if err != nil {
		t.Fatal(err)
	}
	return w["routes"]["a.example.test "+normPath("/")]
}

// Every table of today (all weights 1, or all equal) encodes as it did before
// the feature: the record has no weights.
func TestWeightsEqualEncodeAsBefore(t *testing.T) {
	const golden = `{"id":"r1","b":["10.0.0.1:80","10.0.0.2:80"],"m":1048576,"t":60}`
	for _, ws := range [][]int{{1, 1}, {0, 0}, {5, 5}} {
		if got := routeRecord(t, weightTable(ws...)); got != golden {
			t.Errorf("weights %v: %s", ws, got)
		}
	}
}

func TestWeightsUnequalAreRecorded(t *testing.T) {
	got := routeRecord(t, weightTable(1, 3))
	if want := `"b":["10.0.0.1:80","10.0.0.2:80"],"bw":[1,3]`; !strings.Contains(got, want) {
		t.Errorf("record %s lacks %s", got, want)
	}
	if got := routeRecord(t, weightTable(0, 3)); !strings.Contains(got, `"bw":[1,3]`) {
		t.Errorf("0 is read as 1: %s", got)
	}
}

func TestWeightsOutsideRangeRefused(t *testing.T) {
	for _, ws := range [][]int{{1, 257}, {-1, 1}} {
		if _, _, _, err := wanted(weightTable(ws...)); err == nil {
			t.Errorf("weights %v are accepted", ws)
		}
	}
	if _, _, _, err := wanted(weightTable(1, 256)); err != nil {
		t.Errorf("weight 256: %v", err)
	}
}

// route.js's pick: exact over W requests, retries in list order. Needs njs.
func TestNJSPickStartIsExact(t *testing.T) {
	cases := [][]int{{1, 3}, {3, 1}, {1, 1, 2}, {1, 99}, {10, 90}, {256, 1}, {7, 5, 3}}
	var ops []njsOp
	for _, bw := range cases {
		cs := make([]int, 0, 2000)
		for c := 1; c <= 2000; c++ {
			cs = append(cs, c)
		}
		ops = append(ops, njsOp{"op": "pick", "bw": bw, "cs": cs})
	}
	ops = append(ops, njsOp{"op": "pick", "n": 3, "cs": []int{1, 2, 3, 4}}) // no weights: round robin as before
	out := runNJS(t, ops)
	for i, bw := range cases {
		var picks []int
		if err := json.Unmarshal(out[i], &picks); err != nil {
			t.Fatal(err)
		}
		sum := 0
		for _, w := range bw {
			sum += w
		}
		for from := 0; from+sum <= len(picks) && from < 3*sum; from += sum {
			n := make([]int, len(bw))
			for _, p := range picks[from : from+sum] {
				n[p]++
			}
			for j := range bw {
				if n[j] != bw[j] {
					t.Fatalf("weights %v: window at %d gave %v", bw, from, n)
				}
			}
		}
		run, longest := 0, 0
		for j := range picks {
			if j > 0 && picks[j] == picks[j-1] {
				run++
			} else {
				run = 1
			}
			longest = max(longest, run)
		}
		t.Logf("weights %v: longest run %d", bw, longest)
	}
	var rr []int
	if err := json.Unmarshal(out[len(cases)], &rr); err != nil || len(rr) != 4 || rr[0] != 1 || rr[1] != 2 || rr[2] != 0 || rr[3] != 1 {
		t.Errorf("no weights: %v %v", rr, err)
	}
}
