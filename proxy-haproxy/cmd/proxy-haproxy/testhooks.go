//go:build !podostest

package main

// The test build (go build -tags podostest) has hooks for the conformance
// cases that need a failure on demand (testhooks_on.go). A product build has
// none of them: these are the empty stubs.

// authWriteFails makes the write of an auth record fail in the test build.
func authWriteFails(id string) bool { return false }

// authWritesDone ends the apply that authWriteFails served.
func authWritesDone() {}

// testLuaHook is inserted at the start of every guarded script step.
const testLuaHook = ""

// testLuaExtra is appended to the script.
const testLuaExtra = ""

// tableSize is the size of a stick table: always the given one in a product
// build; the test build can make a table small enough to fill (testhooks_on.go).
func tableSize(name, size string) string { return size }

// busyTestRules adds rules to the in-flight step (none in a product build).
func busyTestRules(r func(string), busy string) {}

// throwTestRules closes a route that has the variable v (a rate or in-flight
// record): in a product build neither step is a script, so nothing there can
// throw; the test build stands in for "a failing step" (rules2_script_failure_closes).
func throwTestRules(r func(string), v string) {}
