package main

import "fmt"

// The cleaned path of rule F1, in HAProxy words (trial H4: no Lua needed).
//
// pathrule.CleanPath decodes every percent escape ONCE, then drops empty and
// "." segments and lets ".." remove the segment before it. Here the same is
// done on the encoded form E of the cleaned path, which is what
// pathrule.EncodePath returns for it (every byte but A-Z a-z 0-9 - . _ ~ and
// "/" as %XX in upper case):
//
//	path,url_dec(0)         every escape decoded once ("%25" gives "%"; a bad escape
//	                        or %00 was refused before)
//	url_enc                 every byte outside the unreserved set as %XX, "/" too
//	regsub(%2F,/,g)         the decoded slashes are separators again
//	normalize-uri           merge slashes, drop "." segments, resolve ".." (a ".." that
//	                        stays above the root is refused afterwards)
//
// Route paths hold unreserved bytes and "/" only, so matching on E equals
// matching on the cleaned path, and the rest of E behind a route's path is
// the EncodePath of the rest. HAProxy needs the request line itself changed
// for normalize-uri to run, so the original path and query are kept in
// txn.pq and put back at once (the raw request goes to the backend unchanged
// unless the route rewrites). A path with only plain bytes (the usual one)
// skips all of it: txn.ck is the path.

// pathSlow matches a raw path that needs the work above: it does not begin
// with "/", holds a byte outside the unreserved set and "/", an empty segment
// or a dot segment. (Only ERE here: the image's HAProxy has PCRE2, a build from
// source may use libc's regex.)
const pathSlow = `^([^/]|\$)|[^A-Za-z0-9._~/-]|//|(^|/)[.][.]?(/|\$)`

// pathInvalid matches a path that is no path at all: it does not begin with
// "/", or has a bad percent escape or %00.
const pathInvalid = `^([^/]|\$)|%(\$|[^0-9A-Fa-f]|[0-9A-Fa-f](\$|[^0-9A-Fa-f])|00)`

// pathAmbiguous is pathrule.Ambiguous without its raw backslash (a separate
// ACL line: a backslash in a bracket expression differs between regex
// engines): %2f %5c %2e %25 %00 %3b in any case, ";", an empty segment, a dot
// segment.
const pathAmbiguous = `%(2f|5c|2e|25|00|3b)|;|//|(^|/)[.][.]?(/|\$)`

// hostHeaderPattern is a Host header with at most a port after one colon, a
// number of 0 to 5 digits up to 65535 (pathrule.HostKey).
const hostHeaderPattern = `^[^:]+(:([0-9]{0,4}|[0-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]))?\$`

// maxConvertible is the longest decoded path the converter chain above may be
// given: url_enc writes up to three bytes for one, into a buffer of bufsize
// bytes (the sample trash), and a result that does not fit is CUT, so the path
// would be routed by a part of itself (round 15f-1, S5: 12,000 "!" and then
// "/../../admin/s" went to the route of "/"). A path that needs the chain and is
// longer than this after decoding is refused, on every host.
func maxConvertible(bufsize int) int { return bufsize / 3 }

// cleanPathRules writes the rules that give txn.ck, the cleaned path in the
// encoded form, and refuse an invalid path with 400 (reason bad_request).
// bufsize is tune.bufsize.
func cleanPathRules(r func(string), ret func(int, string, string) string, bufsize int) {
	r(`acl p_slow path -m reg "` + pathSlow + `"`)
	r(`acl p_inval path -m reg "` + pathInvalid + `"`)
	r(`acl p_amb path -m reg -i "` + pathAmbiguous + `"`)
	r(`acl p_bsl path -m sub "\\"`)
	r(`http-request set-var(txn.sl) int(1) if p_slow`)
	r(`http-request set-var(txn.n) str(bad_request) if { var(txn.sl) -m found } p_inval`)
	r(ret(400, "bad request", `if { var(txn.sl) -m found } p_inval`))
	tooLong := fmt.Sprintf(`if { var(txn.sl) -m found } { path,url_dec(0),length gt %d }`, maxConvertible(bufsize))
	r(`http-request set-var(txn.n) str(bad_request) ` + tooLong)
	r(ret(400, "bad request", tooLong))
	r(`http-request set-var(txn.pq) pathq if { var(txn.sl) -m found }`)
	r(`http-request set-path "%[path,url_dec(0),url_enc,regsub(%2F,/,g)]" if { var(txn.sl) -m found }`)
	r(`http-request normalize-uri path-merge-slashes if { var(txn.sl) -m found }`)
	r(`http-request normalize-uri path-strip-dot if { var(txn.sl) -m found }`)
	r(`http-request normalize-uri path-strip-dotdot if { var(txn.sl) -m found }`)
	r(`http-request set-var(txn.ck) path`)
	r(`http-request set-pathq "%[var(txn.pq)]" if { var(txn.sl) -m found }`)
	// a ".." that went above the root is left in the path by the normalizer
	r(`http-request set-var(txn.n) str(bad_request) if { var(txn.ck) -m reg "(^|/)[.][.](/|\$)" }`)
	r(ret(400, "bad request", `if { var(txn.ck) -m reg "(^|/)[.][.](/|\$)" }`))
}
