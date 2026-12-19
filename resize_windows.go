//go:build windows

package main

import (
	"os"
	"os/exec"
	"syscall"
)

func notifyResize(ch chan<- os.Signal) {}

func detachProc(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x00000008 | 0x00000200}
}
