//go:build windows

package main

import (
	"log"
	"os"

	"golang.org/x/sys/windows"
)

// watchPid waits for the PowerShell process that ran the one-liner to disappear
// (terminal window or tab closed, or that shell exited) and then calls onClose.
func watchPid(pid int, onClose func()) bool {
	if pid <= 0 || pid == os.Getpid() {
		return false
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return false
	}
	go func() {
		defer windows.CloseHandle(h)
		for {
			ev, err := windows.WaitForSingleObject(h, 1000)
			if err != nil {
				return
			}
			if ev == windows.WAIT_OBJECT_0 {
				log.Printf("watched pid %d exited; cleaning up", pid)
				onClose()
				return
			}
		}
	}()
	return true
}

// startTerminalWatch is a no-op on Windows: lifetime is tied via --watch-pid.
func startTerminalWatch(onClose func()) bool { return false }
