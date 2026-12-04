//go:build !linux

package sdk

import "net"

// peerOutside is nil where there are no pid namespaces: no check.
var peerOutside func(net.Conn) (bool, error)
