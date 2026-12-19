//go:build windows

package main

import (
	"os"
	"runtime"
)

func collectSysInfo() *SysInfo {
	host, _ := os.Hostname()
	exe, _ := os.Executable()
	info := &SysInfo{
		OS:       runtime.GOOS,
		Arch:     runtime.GOARCH,
		Hostname: host,
		User:     currentUser(),
		PID:      os.Getpid(),
		Exe:      exe,
		Root:     false,
		Shell:    "powershell",
	}
	if h, err := os.UserHomeDir(); err == nil {
		info.Home = h
	}
	if comspec := os.Getenv("COMSPEC"); comspec != "" {
		info.Shell = "powershell (cmd: " + comspec + ")"
	}
	return info
}
