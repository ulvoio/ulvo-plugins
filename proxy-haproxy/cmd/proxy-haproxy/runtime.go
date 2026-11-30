package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// rtClient talks to HAProxy's runtime socket. Rule H1/S2: ONE command per
// connection and per write (`;` separates commands on that socket, so it never
// appears in a command), and every command has the reply it expects: any other
// reply is an error, which the caller answers with one reload from the files.
type rtClient struct{ sock string }

const rtTimeout = 10 * time.Second

// do sends one command, with an optional payload (lines that follow it, ended
// by an empty line), and returns the reply.
func (r rtClient) do(cmd, payload string, limit int64) (string, error) {
	if strings.ContainsAny(cmd, ";\n\r\x00") {
		return "", errors.New("runtime command with a separator")
	}
	if payload != "" && strings.Contains(payload, "\n\n") {
		return "", errors.New("runtime payload with an empty line")
	}
	ctx, cancel := context.WithTimeout(context.Background(), rtTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", r.sock)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(rtTimeout))
	msg := cmd + "\n"
	if payload != "" {
		msg = cmd + " <<\n" + strings.TrimRight(payload, "\n") + "\n\n"
	}
	if _, err := io.WriteString(conn, msg); err != nil {
		return "", err
	}
	b, err := io.ReadAll(io.LimitReader(conn, limit))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// run sends a command and checks the reply: it must begin with want (after
// trimming), or be empty when want is "".
func (r rtClient) run(cmd, payload, want string) (string, error) {
	reply, err := r.do(cmd, payload, 64<<10)
	if err != nil {
		return "", fmt.Errorf("runtime %s: %w", verb(cmd), err)
	}
	t := strings.TrimSpace(reply)
	if (want == "" && t != "") || !strings.HasPrefix(t, want) {
		// the reply never holds key material: HAProxy names the path and the
		// reason; the payload is never part of it
		return "", fmt.Errorf("runtime %s: unexpected answer %q", verb(cmd), clip(t, 160))
	}
	return t, nil
}

// verb is the first words of a command: what a log line may name.
func verb(cmd string) string {
	f := strings.Fields(cmd)
	return strings.Join(f[:min(len(f), 3)], " ")
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// pid reads the process id HAProxy reports in `show info`.
func (r rtClient) pid() (int, error) {
	reply, err := r.do("show info", "", 16<<10)
	if err != nil {
		return 0, err
	}
	for _, l := range strings.Split(reply, "\n") {
		if v, ok := strings.CutPrefix(l, "Pid: "); ok {
			return strconv.Atoi(strings.TrimSpace(v))
		}
	}
	return 0, errors.New("show info has no Pid")
}

// inflight reads the sessions of every route backend from `show stat`: the
// ID without the r_ prefix. The daemon backend is shared and has no route.
func (r rtClient) inflight() map[string]int {
	reply, err := r.do("show stat", "", 16<<20)
	if err != nil {
		return nil
	}
	out := map[string]int{}
	for _, l := range bytes.Split([]byte(reply), []byte("\n")) {
		f := bytes.Split(l, []byte(","))
		if len(f) < 5 || string(f[1]) != "BACKEND" || !bytes.HasPrefix(f[0], []byte("r_")) {
			continue
		}
		n, err := strconv.Atoi(string(f[4])) // scur
		if err != nil {
			continue
		}
		out[string(f[0][2:])] = n
	}
	return out
}
