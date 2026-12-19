//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

// removeSelf cannot delete a running .exe on Windows, so it schedules a short-lived
// cmd.exe helper that waits for us to exit, then removes the binary and temp dir.
// The helper retries both steps: process and log handles can take a moment to close.
func (c *client) removeSelf() (removed []string, deferred bool) {
	script := filepath.Join(os.TempDir(), "rdbg-clean-"+randomHex(4)+".cmd")
	lines := []string{
		"@echo off",
		"set n=0",
		":wait",
		"ping -n 2 127.0.0.1 >nul",
		"set /a n+=1",
		fmt.Sprintf(`del /f /q "%s" >nul 2>&1`, c.exe),
		fmt.Sprintf(`if not exist "%s" goto rmdir0`, c.exe),
		"if %n% LSS 15 goto wait",
		":rmdir0",
		"set n=0",
		":rmdir",
		fmt.Sprintf(`rmdir /s /q "%s" >nul 2>&1`, c.exeDir),
		fmt.Sprintf(`if not exist "%s" goto done`, c.exeDir),
		"ping -n 2 127.0.0.1 >nul",
		"set /a n+=1",
		"if %n% LSS 15 goto rmdir",
		":done",
		`(goto) 2>nul & del /f /q "%~f0"`,
	}
	if err := os.WriteFile(script, []byte(strings.Join(lines, "\r\n")+"\r\n"), 0o600); err != nil {
		return nil, false
	}
	cmd := exec.Command("cmd.exe", "/c", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x00000008 | 0x00000200}
	if err := cmd.Start(); err != nil {
		_ = os.Remove(script)
		return nil, false
	}
	return []string{c.exe, c.exeDir}, true
}
