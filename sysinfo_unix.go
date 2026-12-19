//go:build !windows

package main

import (
	"os"
	"runtime"

	"golang.org/x/sys/unix"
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
		Root:     os.Geteuid() == 0,
		Shell:    os.Getenv("SHELL"),
	}
	if h, err := os.UserHomeDir(); err == nil {
		info.Home = h
	}
	var u unix.Utsname
	if unix.Uname(&u) == nil {
		info.Kernel = utsStr(u.Sysname[:]) + " " + utsStr(u.Release[:])
	}
	return info
}

func utsStr[T ~int8 | ~uint8](s []T) string {
	b := make([]byte, 0, len(s))
	for _, c := range s {
		if c == 0 {
			break
		}
		b = append(b, byte(c))
	}
	return string(b)
}
