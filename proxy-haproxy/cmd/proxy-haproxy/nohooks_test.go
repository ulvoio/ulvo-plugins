//go:build !podostest

package main

import "testing"

// A product build (no -tags podostest) has no fault hook: the stubs do nothing,
// the script has no hook code and a stick table has the size it was given.
func TestProductBuildHasNoFaultHooks(t *testing.T) {
	t.Setenv("PODOS_TEST_SIZE_BUSY", "8")
	if authWriteFails("a-0000000000000000") {
		t.Error("the auth write fails on demand in a product build")
	}
	if testLuaHook != "" || testLuaExtra != "" {
		t.Error("the script has hook code in a product build")
	}
	if got := tableSize("st_busy", "16384"); got != "16384" {
		t.Errorf("tableSize = %q, want the given size: the environment must not change it", got)
	}
	var lines []string
	busyTestRules(func(s string) { lines = append(lines, s) }, "x")
	throwTestRules(func(s string) { lines = append(lines, s) }, "txn.qrt")
	if len(lines) != 0 {
		t.Errorf("hook rules in the configuration of a product build: %q", lines)
	}
}
