package main

import "testing"

func TestHardenMakesTheProcessNonDumpable(t *testing.T) {
	if err := hardenProcess(); err != nil {
		t.Fatal(err)
	}
	if d, err := dumpable(); err != nil || d != 0 {
		t.Fatalf("dumpable = %d, %v", d, err)
	}
}
