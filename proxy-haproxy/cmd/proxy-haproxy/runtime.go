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
	"sync"
	"sync/atomic"
	"time"

	"github.com/podos-org/podos-plugins/internal/adapter"
)

// rtClient talks to HAProxy's runtime socket. Rule H1/S2: ONE command per
// connection and per write (`;` separates commands on that socket, so it never
// appears in a command), and every command has the reply it expects: any other
// reply is an error, which the caller answers with one reload from the files.
//
// calls counts the commands this client has sent (shared by every copy of it):
// HAProxy counts each of them in CumReq (measured), and they are not traffic.
// It may be nil (no count).
type rtClient struct {
	sock  string
	calls *atomic.Uint64
}

// callCount is the number of commands sent so far.
func (r rtClient) callCount() uint64 {
	if r.calls == nil {
		return 0
	}
	return r.calls.Load()
}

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
	// Counted before the command is written: the count is never below what
	// HAProxy has counted, so the traffic derived from it is never too high.
	if r.calls != nil {
		r.calls.Add(1)
	}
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

// info is what the adapter reads of `show info`: the process and its own
// cumulative counters since that process started.
type info struct {
	Pid         int
	CumReq      uint64 // requests the process has taken
	CumConns    uint64 // connections it has accepted
	DroppedLogs uint64 // log messages it could not write
}

// parseInfo reads the "Key: value" lines of `show info`. Pid must be there; a
// counter that is missing or not a number stays zero (an older HAProxy).
func parseInfo(reply string) (info, error) {
	var in info
	havePid := false
	for _, l := range strings.Split(reply, "\n") {
		k, v, ok := strings.Cut(l, ": ")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "Pid":
			n, err := strconv.Atoi(v)
			if err != nil {
				return info{}, errors.New("show info: Pid is not a number")
			}
			in.Pid, havePid = n, true
		case "CumReq":
			in.CumReq, _ = strconv.ParseUint(v, 10, 64)
		case "CumConns":
			in.CumConns, _ = strconv.ParseUint(v, 10, 64)
		case "DroppedLogs":
			in.DroppedLogs, _ = strconv.ParseUint(v, 10, 64)
		}
	}
	if !havePid {
		return info{}, errors.New("show info has no Pid")
	}
	return in, nil
}

func (r rtClient) info() (info, error) {
	reply, err := r.do("show info", "", 16<<10)
	if err != nil {
		return info{}, err
	}
	return parseInfo(reply)
}

// pid reads the process id HAProxy reports in `show info`.
func (r rtClient) pid() (int, error) {
	in, err := r.info()
	return in.Pid, err
}

// ownCounters gives the Meter the proxy's own counts, kept monotonic across
// reloads and restarts: a new HAProxy process counts from zero, so the last
// values seen of the process before it are added to a base. It is read only
// at a flush while busy: one `show info`. A failed read returns the last
// totals. What the old process counts between the last read and its exit is
// not in the total (bounded: reload folds just before the new process starts).
//
// CumReq counts every command sent to the stats socket, the adapter's own
// included (measured in the trial): the commands the client sent to a process
// are subtracted, so ProxyRequests is the traffic. The commands between the
// last read of an old process and the first of the next are taken as the new
// process's: a count that is a little low, never too high.
type ownCounters struct {
	rc        rtClient
	mu        sync.Mutex
	pid       int
	last      info   // the current process's values at the last read
	base      info   // the sum of the earlier processes' last values
	net       uint64 // the current process's requests less our commands
	baseNet   uint64 // the same, summed over the earlier processes
	startCall uint64 // the client's command count when the current process began
	lastCall  uint64 // the client's command count at the last read
}

func (o *ownCounters) read() adapter.Own {
	// mu is held across the command: two reads must not interleave their
	// replies and command counts (the count of calls would then be taken for the
	// wrong reply).
	o.mu.Lock()
	defer o.mu.Unlock()
	in, err := o.rc.info()
	calls := o.rc.callCount() // after the reply: it includes this command
	if err == nil {
		o.take(in, calls)
	}
	return adapter.Own{
		ProxyRequests:       o.baseNet + o.net,
		ConnectionsAccepted: o.base.CumConns + o.last.CumConns,
		LinesLost:           o.base.DroppedLogs + o.last.DroppedLogs,
	}
}

// fold reads the running process once more, before a reload starts its
// successor, so that its counts reach the base.
func (o *ownCounters) fold() { o.read() }

// probe is `show info` for the readiness poll after a reload. It goes through
// the same bookkeeping as read: a reply from the old process (which may still
// answer until the new one has taken the socket) brings its last counts in,
// and the first reply of the new one fixes where its own commands start. What
// the old process counts after its last answered command is lost: the new
// process owns the socket path, so the old one is no longer reachable.
func (o *ownCounters) probe() (info, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	in, err := o.rc.info()
	calls := o.rc.callCount()
	if err == nil {
		o.take(in, calls)
	}
	return in, err
}

// take records a reading. Called with mu held.
func (o *ownCounters) take(in info, calls uint64) {
	if o.pid != 0 && in.Pid != o.pid {
		o.base.CumConns += o.last.CumConns
		o.base.DroppedLogs += o.last.DroppedLogs
		o.baseNet += o.net
		o.last, o.net = info{}, 0
		// Only this command is known to have reached the new process: the
		// polls sent between the last read of the old process and now were
		// answered by the old one (or by nobody), so they are not subtracted
		// from the new process's count (measured: that cost 7 to 10 requests
		// at every reload).
		o.startCall = calls - min(calls, 1)
	}
	o.pid = in.Pid
	// within a process the counters only grow; a smaller value is not taken
	o.last.CumReq = max(o.last.CumReq, in.CumReq)
	own := calls - min(calls, o.startCall)
	o.net = max(o.net, o.last.CumReq-min(o.last.CumReq, own))
	o.lastCall = calls
	o.last.CumConns = max(o.last.CumConns, in.CumConns)
	o.last.DroppedLogs = max(o.last.DroppedLogs, in.DroppedLogs)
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
