//go:build windows

package main

import (
	"context"
	"log"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/UserExistsError/conpty"
)

type winPty struct {
	c         *conpty.ConPty
	pid       int
	closeOnce sync.Once
	done      chan struct{}
	exitCode  int
	exitErr   error
}

// newWinPty watches the shell process: when it exits, the pseudoconsole is closed so a
// blocking Read returns (ConPTY does not signal EOF on its own), and the exit code is kept.
func newWinPty(c *conpty.ConPty) *winPty {
	p := &winPty{c: c, pid: c.Pid(), done: make(chan struct{})}
	go func() {
		code, err := c.Wait(context.Background())
		p.exitCode = int(code)
		p.exitErr = err
		p.closeOnce.Do(func() { _ = c.Close() })
		close(p.done)
	}()
	return p
}

func (p *winPty) Read(b []byte) (int, error)  { return p.c.Read(b) }
func (p *winPty) Write(b []byte) (int, error) { return p.c.Write(b) }
func (p *winPty) Resize(cols, rows int) error { return p.c.Resize(cols, rows) }

func (p *winPty) Kill() {
	select {
	case <-p.done:
		return
	default:
	}
	log.Printf("winpty taskkill /T /F /PID %d", p.pid)
	k := exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(p.pid))
	k.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := k.CombinedOutput()
	log.Printf("winpty taskkill result: err=%v out=%q", err, string(out))
}

func (p *winPty) Wait() (int, error) {
	<-p.done
	if p.exitErr != nil {
		return -1, p.exitErr
	}
	return p.exitCode, nil
}

func (p *winPty) Close() error {
	p.closeOnce.Do(func() { _ = p.c.Close() })
	return nil
}

func startPTY(shell string, cols, rows int, cwd string) (ptySession, error) {
	line := `powershell.exe -NoLogo -NoProfile`
	switch strings.ToLower(shell) {
	case "cmd", "cmd.exe":
		line = `cmd.exe`
	case "pwsh", "pwsh.exe":
		line = `pwsh.exe -NoLogo -NoProfile`
	}
	if cols <= 0 {
		cols = 120
	}
	if rows <= 0 {
		rows = 30
	}
	opts := []conpty.ConPtyOption{conpty.ConPtyDimensions(cols, rows)}
	if cwd != "" {
		opts = append(opts, conpty.ConPtyWorkDir(cwd))
	}
	c, err := conpty.Start(line, opts...)
	if err != nil {
		return nil, err
	}
	return newWinPty(c), nil
}

// buildExecCmd builds a non-interactive shell invocation (PowerShell by default).
func buildExecCmd(cmdStr, shell string) *exec.Cmd {
	switch strings.ToLower(shell) {
	case "cmd", "cmd.exe":
		return exec.Command("cmd.exe", "/d", "/s", "/c", cmdStr)
	case "pwsh", "pwsh.exe":
		if p, err := exec.LookPath("pwsh.exe"); err == nil {
			return exec.Command(p, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", psWrap(cmdStr))
		}
		return exec.Command("powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", psWrap(cmdStr))
	default:
		if p, err := exec.LookPath("powershell.exe"); err == nil {
			return exec.Command(p, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", psWrap(cmdStr))
		}
		return exec.Command("cmd.exe", "/d", "/s", "/c", cmdStr)
	}
}

// psWrap makes PowerShell emit UTF-8, turn non-terminating errors into failures,
// and propagate the exit code of the last native command.
func psWrap(cmdStr string) string {
	return "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $OutputEncoding=[Console]::OutputEncoding; " +
		"$ProgressPreference='SilentlyContinue'; $ErrorActionPreference='Stop'; " +
		"try { " + cmdStr + " } catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }; " +
		"if ($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0) { exit $LASTEXITCODE }"
}

func setProcAttrs(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
}

func killTree(p *os.Process) {
	if p == nil {
		return
	}
	k := exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(p.Pid))
	k.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = k.Run()
	_ = p.Kill()
}

func execEnv() []string {
	return mergedEnv(map[string]string{"TERM": "dumb", "PAGER": "more"})
}

func fileExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir()
}
