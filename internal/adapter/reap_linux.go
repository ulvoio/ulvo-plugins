package adapter

import (
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
)

// StartReaper makes the adapter a proper process 1 (mu is held while a child is
// started, keep gives the pid of the proxy master): a child it did not start
// (an nginx worker whose master was killed) becomes its child and stays a
// zombie until somebody waits for it. On every SIGCHLD the zombies that are
// not nginx's master are waited for. The master is left to exec's own Wait,
// which needs its status. Outside a container (a test) the adapter is not
// process 1 and this does nothing.
func StartReaper(mu sync.Locker, keep func() int) {
	if os.Getpid() != 1 {
		return
	}
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGCHLD)
	go func() {
		for range ch {
			mu.Lock()
			reapZombies(keep())
			mu.Unlock()
		}
	}()
}

// reapZombies waits for every zombie child of this process except keep.
func reapZombies(keep int) {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return
	}
	me := os.Getpid()
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == keep || pid == me {
			continue
		}
		if state, ppid := procState(pid); state == 'Z' && ppid == me {
			var ws syscall.WaitStatus
			_, _ = syscall.Wait4(pid, &ws, syscall.WNOHANG, nil)
		}
	}
}

// procState reads the state letter and the parent of a process from
// /proc/PID/stat; the name in it may hold spaces and brackets, so the fields
// are taken after its last ")".
func procState(pid int) (state byte, ppid int) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, 0
	}
	i := len(b) - 1
	for i >= 0 && b[i] != ')' {
		i--
	}
	// "... ) S 1 ..." : state, then the parent
	rest := b[i+1:]
	if i < 0 || len(rest) < 4 {
		return 0, 0
	}
	state = rest[1]
	j := 3
	k := j
	for k < len(rest) && rest[k] >= '0' && rest[k] <= '9' {
		k++
	}
	ppid, _ = strconv.Atoi(string(rest[j:k]))
	return state, ppid
}
