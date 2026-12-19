//go:build !windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"

	"github.com/creack/pty"
)

type unixPty struct {
	f   *os.File
	cmd *exec.Cmd
}

func (p *unixPty) Read(b []byte) (int, error)  { return p.f.Read(b) }
func (p *unixPty) Write(b []byte) (int, error) { return p.f.Write(b) }

func (p *unixPty) Resize(cols, rows int) error {
	return pty.Setsize(p.f, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)})
}

func (p *unixPty) Kill() {
	if p.cmd.Process != nil {
		_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
		_ = p.cmd.Process.Kill()
	}
	_ = p.f.Close()
}

func (p *unixPty) Wait() (int, error) {
	err := p.cmd.Wait()
	if err == nil {
		return 0, nil
	}
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode(), nil
	}
	return -1, err
}

func (p *unixPty) Close() error { return p.f.Close() }

func startPTY(shell string, cols, rows int, cwd string) (ptySession, error) {
	name := shell
	if name == "" {
		for _, cand := range []string{"bash", "zsh", "sh"} {
			if _, err := exec.LookPath(cand); err == nil {
				name = cand
				break
			}
		}
	}
	if name == "" {
		name = "sh"
	}
	p, err := exec.LookPath(name)
	if err != nil {
		return nil, fmt.Errorf("shell %q not found", name)
	}
	cmd := exec.Command(p)
	cmd.Dir = cwd
	cmd.Env = mergedEnv(map[string]string{"TERM": "xterm-256color", "COLORTERM": "truecolor"})
	if cols <= 0 {
		cols = 120
	}
	if rows <= 0 {
		rows = 30
	}
	f, err := pty.StartWithSize(cmd, &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)})
	if err != nil {
		return nil, err
	}
	return &unixPty{f: f, cmd: cmd}, nil
}

// buildExecCmd builds a non-interactive shell invocation.
func buildExecCmd(cmdStr, shell string) *exec.Cmd {
	name := shell
	if name == "" {
		switch {
		case fileExists("/bin/bash"):
			name = "bash"
		case fileExists("/bin/zsh"):
			name = "zsh"
		default:
			name = "sh"
		}
	}
	p, err := exec.LookPath(name)
	if err != nil {
		p = "/bin/sh"
	}
	switch name {
	case "powershell", "pwsh":
		return exec.Command(p, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", cmdStr)
	default:
		return exec.Command(p, "-c", cmdStr)
	}
}

func setProcAttrs(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func killTree(p *os.Process) {
	if p == nil {
		return
	}
	_ = syscall.Kill(-p.Pid, syscall.SIGKILL)
	_ = p.Kill()
}

func execEnv() []string {
	return mergedEnv(map[string]string{
		"TERM": "dumb", "PAGER": "cat", "GIT_PAGER": "cat", "SYSTEMD_PAGER": "cat",
	})
}

func fileExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir()
}
