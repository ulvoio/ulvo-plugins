//go:build podostest

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// The test build: the conformance test (ProxyTestControl) switches a failure
// on by a file in the plugin directory; nothing in a product build reads them.

var testDir = os.Getenv("PODOS_PLUGIN_DIR")

func authWriteFails(id string) bool {
	_, err := os.Stat(filepath.Join(testDir, "test-auth-write-fail"))
	return err == nil
}

func authWritesDone() { _ = os.Remove(filepath.Join(testDir, "test-auth-write-fail")) }

var testLuaHook = fmt.Sprintf(`local th = io.open(%q, "r")
    if th then local s = th:read("a"); th:close(); error(s) end`, filepath.Join(testDir, "test-throw"))

// the fetches answer true while the file is there
var testLuaExtra = fmt.Sprintf(`
core.register_fetches("podos_lose", function(txn)
  local f = io.open(%q, "r")
  if f then f:close() return true end
  return false
end)
core.register_fetches("podos_throwing", function(txn)
  local f = io.open(%q, "r")
  if f then f:close() return true end
  return false
end)
`, filepath.Join(testDir, "test-lose-counters"), filepath.Join(testDir, "test-throw"))

// tableSize reads PODOS_TEST_SIZE_<NAME> (a number) so a test can fill a table
// with a few requests; any other value is ignored.
func tableSize(name, size string) string {
	v := os.Getenv("PODOS_TEST_SIZE_" + strings.ToUpper(strings.TrimPrefix(name, "st_")))
	if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= 1<<20 {
		return v
	}
	return size
}

func busyTestRules(r func(string), busy string) {
	r(`http-request set-var(txn.n) str(busy) if { var(txn.qbz) -m found } { lua.podos_lose -m bool }`)
	r(busy + `if { var(txn.qbz) -m found } { lua.podos_lose -m bool }`)
}

func throwTestRules(r func(string), v string) {
	r(`http-request return status 503 content-type text/plain string "service unavailable" if { var(` + v + `) -m found } { lua.podos_throwing -m bool }`)
}
