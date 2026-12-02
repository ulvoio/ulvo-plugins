package adapter

import "testing"

func TestBackendWeight(t *testing.T) {
	for in, want := range map[int]int{0: 1, 1: 1, 3: 3, 256: 256} {
		if got, err := BackendWeight(in); err != nil || got != want {
			t.Errorf("BackendWeight(%d) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []int{-1, 257, 1 << 20} {
		if _, err := BackendWeight(in); err == nil {
			t.Errorf("BackendWeight(%d) is accepted", in)
		}
	}
	if !EqualWeights(nil) || !EqualWeights([]int{2, 2}) || EqualWeights([]int{1, 3}) {
		t.Error("EqualWeights")
	}
}
