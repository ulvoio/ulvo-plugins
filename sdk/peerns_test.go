package sdk

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"testing"
)

// The guard hands on a peer judged outside, and closes (before a byte is read)
// one judged inside or one it cannot judge.
func TestPeerGuardRefusesInsideAndUnknown(t *testing.T) {
	for _, c := range []struct {
		name    string
		outside bool
		err     error
		served  bool
	}{
		{"outside", true, nil, true},
		{"inside", false, nil, false},
		{"unreadable credentials", true, errors.New("x"), false},
	} {
		inner, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		g := &peerGuard{Listener: inner, log: slog.New(slog.NewTextHandler(io.Discard, nil)),
			outside: func(net.Conn) (bool, error) { return c.outside, c.err }}
		got := make(chan net.Conn, 1)
		go func() {
			conn, err := g.Accept()
			if err != nil {
				close(got)
				return
			}
			got <- conn
		}()
		cl, err := net.Dial("tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		if c.served {
			if conn := <-got; conn == nil {
				t.Errorf("%s: not served", c.name)
			} else {
				conn.Close()
			}
		} else {
			// the server side is closed: the client reads EOF; Accept keeps waiting
			buf := make([]byte, 1)
			if _, err := cl.Read(buf); err == nil {
				t.Errorf("%s: the connection was not closed", c.name)
			}
			select {
			case <-got:
				t.Errorf("%s: a refused peer was served", c.name)
			default:
			}
			inner.Close()
		}
		cl.Close()
		inner.Close()
	}
}
