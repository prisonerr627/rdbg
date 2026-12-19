//go:build !windows

package main

import (
	"os"
	"os/exec"
	"syscall"
)

func notifyResize(ch chan<- os.Signal) {
	signalNotify(ch, syscall.SIGWINCH)
}

// detachProc puts the child in a new session so it survives the parent exiting.
func detachProc(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}
