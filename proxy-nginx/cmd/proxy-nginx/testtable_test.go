package main

import "github.com/podos-org/podos-plugins/sdk"

// testTable is a table with the usual limits; it is here, without a build
// tag, because tests of every platform use it.
func testTable(hosts []sdk.ProxyHost, routes []sdk.ProxyRoute) sdk.ProxyTable {
	return sdk.ProxyTable{
		OperationID: "t", Generation: 1, DaemonBackend: "127.0.0.1:9",
		Limits: sdk.ProxyLimits{HeaderBytes: 32768, HeaderTimeoutSeconds: 10, IdleTimeoutSeconds: 120,
			BodyIdleTimeoutSeconds: 60, DialTimeoutSeconds: 5, DialAttempts: 3, HTTP2MaxStreams: 32},
		Hosts: hosts, Routes: routes,
	}
}
