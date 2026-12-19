//go:build !windows

package main

import (
	"log"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// startTerminalWatch arms auto-cleanup for the terminal the one-liner was pasted in.
// It only arms when the process has a controlling terminal (i.e. the bootstrap was
// run from an interactive shell): the agent watches the session leader (that
// interactive shell) and calls onClose when it disappears — terminal window closed,
// tab closed, ssh session ended, or the shell exited.
// Without a controlling terminal (script, cron, service, non-interactive ssh
// command) it does nothing, so the agent keeps running as before.
func startTerminalWatch(onClose func()) bool {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return false
	}
	tty.Close()
	sid, err := unix.Getsid(0)
	if err != nil || sid <= 0 || sid == os.Getpid() {
		return false
	}
	go func() {
		t := time.NewTicker(1500 * time.Millisecond)
		defer t.Stop()
		for range t.C {
			if err := unix.Kill(sid, 0); err == unix.ESRCH {
				log.Printf("terminal session %d ended; cleaning up", sid)
				onClose()
				return
			}
		}
	}()
	return true
}

// watchPid is Windows-only (the PowerShell that ran the one-liner passes --watch-pid).
func watchPid(pid int, onClose func()) bool { return false }
