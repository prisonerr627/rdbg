package main

import (
	"bytes"
	"crypto/cipher"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

type procHandle struct {
	pid  int
	kill func()
}

type putState struct {
	f    *os.File
	n    int64
	path string
}

type client struct {
	server string
	token  string
	psk    string
	aead   cipher.AEAD
	exe    string
	exeDir string

	wmu sync.Mutex
	fc  *frameConn

	watchPid  int
	watchOnce sync.Once

	mu      sync.Mutex
	procs   map[int]*procHandle
	ptys    map[string]ptySession
	puts    map[string]*putState
	cleaned bool
}

func cmdConnect(args []string) int {
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	server := fs.String("server", os.Getenv("RDBG_SERVER"), "relay base URL, e.g. https://xxx.trycloudflare.com")
	psk := fs.String("psk", os.Getenv("RDBG_PSK"), "target key (from the one-liner)")
	watch := fs.Int("watch-pid", 0, "clean up when this PID exits (Windows: the PowerShell that ran the one-liner)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *server == "" || *psk == "" {
		fmt.Fprintln(os.Stderr, "rdbg connect: --server and --psk are required (the one-liner sets them)")
		return 2
	}
	// The public target id is derived one-way from the key; relay rejects unknown ids.
	c, err := newClient(*server, deriveToken(*psk), *psk)
	if err != nil {
		fmt.Fprintln(os.Stderr, "rdbg connect:", err)
		return 1
	}
	c.watchPid = *watch
	if lp := os.Getenv("RDBG_LOG"); lp != "" {
		if f, err := os.OpenFile(lp, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
			log.SetOutput(f)
			defer f.Close()
		}
	}
	c.run()
	return 0
}

func newClient(server, token, psk string) (*client, error) {
	aead, err := newAEAD(psk, token)
	if err != nil {
		return nil, err
	}
	exe, _ := os.Executable()
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	return &client{
		server: strings.TrimRight(server, "/"),
		token:  token,
		psk:    psk,
		aead:   aead,
		exe:    exe,
		exeDir: filepath.Dir(exe),
		procs:  map[int]*procHandle{},
		ptys:   map[string]ptySession{},
		puts:   map[string]*putState{},
	}, nil
}

func (c *client) wsURL() string {
	base := c.server
	switch {
	case strings.HasPrefix(base, "https://"):
		base = "wss://" + strings.TrimPrefix(base, "https://")
	case strings.HasPrefix(base, "http://"):
		base = "ws://" + strings.TrimPrefix(base, "http://")
	case !strings.Contains(base, "://"):
		base = "wss://" + base
	}
	return base + "/ws/client?token=" + url.QueryEscape(c.token)
}

func (c *client) reply(m Msg) {
	c.wmu.Lock()
	fc := c.fc
	c.wmu.Unlock()
	if fc != nil {
		_ = fc.send(m)
	}
}

// armWatchers ties the agent's lifetime to the terminal the one-liner was pasted in.
// Unix: auto-detects a controlling terminal and watches its session leader.
// Windows: watches the --watch-pid passed by the PowerShell bootstrap.
// Without a terminal (scripts, cron, non-interactive ssh) nothing is armed.
func (c *client) armWatchers() {
	c.watchOnce.Do(func() {
		if c.watchPid > 0 {
			if watchPid(c.watchPid, func() { c.autoCleanup("watched process exited") }) {
				log.Printf("watching pid %d; will clean up when it exits", c.watchPid)
			}
			return
		}
		if startTerminalWatch(func() { c.autoCleanup("terminal closed") }) {
			log.Printf("watching terminal session; will clean up when the terminal closes")
		}
	})
}

// autoCleanup runs the normal cleanup path (kill children, delete the agent binary,
// notify the relay so the target key is revoked) without a controller request.
func (c *client) autoCleanup(reason string) {
	c.mu.Lock()
	already := c.cleaned
	c.mu.Unlock()
	if already {
		return
	}
	log.Printf("auto cleanup: %s", reason)
	c.doCleanup(&Msg{Type: "cleanup"})
	c.wmu.Lock()
	fc := c.fc
	c.wmu.Unlock()
	if fc != nil {
		fc.ws.close()
	}
}

func (c *client) run() {
	start := time.Now()
	var lastOK time.Time
	backoff := time.Second
	hostname, _ := os.Hostname()
	uname := currentUser()
	for {
		conn, resp, err := websocket.DefaultDialer.Dial(c.wsURL(), nil)
		if err != nil {
			if resp != nil && (resp.StatusCode == 401 || resp.StatusCode == 403 || resp.StatusCode == 404) {
				log.Printf("token rejected by relay; exiting")
				c.removeSelf()
				return
			}
			ref := start
			if !lastOK.IsZero() {
				ref = lastOK
			}
			if time.Since(ref) > 180*time.Second {
				log.Printf("relay unreachable: %v; exiting", err)
				c.removeSelf()
				return
			}
			time.Sleep(backoff)
			if backoff < 8*time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = time.Second
		fc := newFrameConn(conn, c.aead)
		conn.SetReadLimit(64 << 20)
		_ = conn.SetReadDeadline(time.Now().Add(20 * time.Second))
		hello := Msg{
			Type: "hello", Token: c.token, OS: runtime.GOOS, Arch: runtime.GOARCH,
			Hostname: hostname, User: uname, Version: version, PID: os.Getpid(), Exe: c.exe,
		}
		if err := fc.send(hello); err != nil {
			conn.Close()
			continue
		}
		data, err := fc.read()
		if err != nil {
			if websocket.IsCloseError(err, websocket.ClosePolicyViolation) {
				log.Printf("handshake rejected by relay (wrong token or key); exiting")
				c.removeSelf()
				return
			}
			conn.Close()
			continue
		}
		var ack Msg
		if json.Unmarshal(data, &ack) != nil || ack.Type != "hello_ok" {
			conn.Close()
			time.Sleep(time.Second)
			continue
		}
		c.wmu.Lock()
		c.fc = fc
		c.wmu.Unlock()
		lastOK = time.Now()
		log.Printf("connected to %s as %s (%s/%s)", c.server, c.token, runtime.GOOS, runtime.GOARCH)
		c.armWatchers()
		stop := make(chan struct{})
		go func() {
			t := time.NewTicker(20 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-t.C:
					if fc.ws.ping() != nil {
						return
					}
				case <-stop:
					return
				}
			}
		}()
		c.serve(fc)
		close(stop)
		conn.Close()
		c.wmu.Lock()
		c.fc = nil
		c.wmu.Unlock()
		c.mu.Lock()
		cleaned := c.cleaned
		c.mu.Unlock()
		if cleaned {
			return
		}
		if time.Since(lastOK) > 180*time.Second {
			c.removeSelf()
			return
		}
		time.Sleep(time.Second)
	}
}

func (c *client) serve(fc *frameConn) {
	conn := fc.ws.ws
	_ = conn.SetReadDeadline(time.Now().Add(75 * time.Second))
	conn.SetPongHandler(func(string) error {
		_ = conn.SetReadDeadline(time.Now().Add(75 * time.Second))
		return nil
	})
	for {
		data, err := fc.read()
		if err != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(75 * time.Second))
		var m Msg
		if json.Unmarshal(data, &m) != nil {
			continue
		}
		switch m.Type {
		case "exec":
			go c.handleExec(&m)
		case "sysinfo":
			go c.handleSysInfo(&m)
		case "get":
			go c.handleGet(&m)
		case "put":
			c.handlePut(&m)
		case "put_data":
			c.handlePutData(&m)
		case "put_end":
			c.handlePutEnd(&m)
		case "pty_open":
			go c.handlePtyOpen(&m)
		case "pty_input":
			c.handlePtyInput(&m)
		case "pty_resize":
			c.handlePtyResize(&m)
		case "pty_close":
			c.handlePtyClose(&m)
		case "cleanup":
			c.doCleanup(&m)
			return
		}
	}
}

func (c *client) handleSysInfo(m *Msg) {
	c.reply(Msg{Type: "sysinfo", ID: m.ID, Info: collectSysInfo()})
}

func (c *client) handleExec(m *Msg) {
	start := time.Now()
	cmd := buildExecCmd(m.Cmd, m.Shell)
	if m.Cwd != "" {
		cmd.Dir = m.Cwd
	}
	cmd.Env = execEnv()
	if m.Stdin != "" {
		if d, err := b64dec(m.Stdin); err == nil {
			cmd.Stdin = bytes.NewReader(d)
		}
	}
	outPipe, err := cmd.StdoutPipe()
	if err != nil {
		c.reply(Msg{Type: "exit", ID: m.ID, Code: -1, Error: err.Error()})
		return
	}
	errPipe, err := cmd.StderrPipe()
	if err != nil {
		c.reply(Msg{Type: "exit", ID: m.ID, Code: -1, Error: err.Error()})
		return
	}
	setProcAttrs(cmd)
	if err := cmd.Start(); err != nil {
		c.reply(Msg{Type: "exit", ID: m.ID, Code: -1, Error: err.Error()})
		return
	}
	proc := cmd.Process
	pid := proc.Pid
	c.track(pid, func() { killTree(proc) })
	defer c.untrack(pid)

	var timedOut int32
	var tm *time.Timer
	if m.TimeoutMS > 0 {
		tm = time.AfterFunc(time.Duration(m.TimeoutMS)*time.Millisecond, func() {
			atomic.StoreInt32(&timedOut, 1)
			killTree(proc)
		})
	}
	var wg sync.WaitGroup
	stream := func(r io.Reader, typ string) {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			n, rerr := r.Read(buf)
			if n > 0 {
				c.reply(Msg{Type: typ, ID: m.ID, Data: b64enc(buf[:n])})
			}
			if rerr != nil {
				return
			}
		}
	}
	wg.Add(2)
	go stream(outPipe, "stdout")
	go stream(errPipe, "stderr")
	wg.Wait()
	werr := cmd.Wait()
	if tm != nil {
		tm.Stop()
	}
	code := 0
	emsg := ""
	if werr != nil {
		if ee, ok := werr.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			code = -1
			emsg = werr.Error()
		}
	}
	if atomic.LoadInt32(&timedOut) == 1 {
		emsg = fmt.Sprintf("timeout after %s (process killed)", time.Duration(m.TimeoutMS)*time.Millisecond)
	}
	c.reply(Msg{Type: "exit", ID: m.ID, Code: code, Error: emsg, DurationMS: time.Since(start).Milliseconds()})
}

func (c *client) track(pid int, kill func()) {
	c.mu.Lock()
	c.procs[pid] = &procHandle{pid: pid, kill: kill}
	c.mu.Unlock()
}

func (c *client) untrack(pid int) {
	c.mu.Lock()
	delete(c.procs, pid)
	c.mu.Unlock()
}

func (c *client) handlePtyOpen(m *Msg) {
	p, err := startPTY(m.Shell, m.Cols, m.Rows, m.Cwd)
	if err != nil {
		c.reply(Msg{Type: "pty_exit", ID: m.ID, Code: -1, Error: err.Error()})
		return
	}
	c.mu.Lock()
	c.ptys[m.ID] = p
	c.mu.Unlock()
	log.Printf("pty_open id=%s shell=%q", m.ID, m.Shell)
	buf := make([]byte, 32*1024)
	for {
		n, rerr := p.Read(buf)
		if n > 0 {
			c.reply(Msg{Type: "pty_data", ID: m.ID, Data: b64enc(buf[:n])})
		}
		if rerr != nil {
			break
		}
	}
	code, werr := p.Wait()
	p.Close()
	c.mu.Lock()
	delete(c.ptys, m.ID)
	c.mu.Unlock()
	emsg := ""
	if werr != nil {
		emsg = werr.Error()
	}
	c.reply(Msg{Type: "pty_exit", ID: m.ID, Code: code, Error: emsg})
}

func (c *client) handlePtyInput(m *Msg) {
	c.mu.Lock()
	p := c.ptys[m.ID]
	c.mu.Unlock()
	if p == nil {
		return
	}
	if d, err := b64dec(m.Data); err == nil {
		_, _ = p.Write(d)
	}
}

func (c *client) handlePtyResize(m *Msg) {
	c.mu.Lock()
	p := c.ptys[m.ID]
	c.mu.Unlock()
	if p != nil && m.Cols > 0 && m.Rows > 0 {
		_ = p.Resize(m.Cols, m.Rows)
	}
}

func (c *client) handlePtyClose(m *Msg) {
	c.mu.Lock()
	p := c.ptys[m.ID]
	c.mu.Unlock()
	log.Printf("pty_close id=%s found=%v", m.ID, p != nil)
	if p != nil {
		p.Kill()
	}
}

func (c *client) handleGet(m *Msg) {
	f, err := os.Open(m.Path)
	if err != nil {
		c.reply(Msg{Type: "file_end", ID: m.ID, OK: boolPtr(false), Error: err.Error()})
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.IsDir() {
		e := "not a regular file"
		if err != nil {
			e = err.Error()
		}
		c.reply(Msg{Type: "file_end", ID: m.ID, OK: boolPtr(false), Error: e})
		return
	}
	buf := make([]byte, 256*1024)
	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			c.reply(Msg{Type: "file_data", ID: m.ID, Data: b64enc(buf[:n])})
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			c.reply(Msg{Type: "file_end", ID: m.ID, OK: boolPtr(false), Error: rerr.Error()})
			return
		}
	}
	c.reply(Msg{Type: "file_end", ID: m.ID, OK: boolPtr(true), Size: fi.Size()})
}

func (c *client) handlePut(m *Msg) {
	if m.Path == "" {
		c.reply(Msg{Type: "put_ack", ID: m.ID, OK: boolPtr(false), Error: "empty path"})
		return
	}
	if dir := filepath.Dir(m.Path); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o755)
	}
	f, err := os.OpenFile(m.Path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		c.reply(Msg{Type: "put_ack", ID: m.ID, OK: boolPtr(false), Error: err.Error()})
		return
	}
	c.mu.Lock()
	c.puts[m.ID] = &putState{f: f, path: m.Path}
	c.mu.Unlock()
	c.reply(Msg{Type: "put_ack", ID: m.ID, OK: boolPtr(true)})
}

func (c *client) handlePutData(m *Msg) {
	c.mu.Lock()
	ps := c.puts[m.ID]
	c.mu.Unlock()
	if ps == nil {
		return
	}
	d, err := b64dec(m.Data)
	if err != nil {
		c.finishPut(m.ID, false, err.Error())
		return
	}
	if _, err := ps.f.Write(d); err != nil {
		c.finishPut(m.ID, false, err.Error())
		return
	}
	ps.n += int64(len(d))
}

func (c *client) handlePutEnd(m *Msg) {
	c.mu.Lock()
	ps := c.puts[m.ID]
	c.mu.Unlock()
	if ps == nil {
		c.reply(Msg{Type: "put_ok", ID: m.ID, OK: boolPtr(false), Error: "no such upload"})
		return
	}
	c.finishPut(m.ID, true, "")
}

func (c *client) finishPut(id string, ok bool, emsg string) {
	c.mu.Lock()
	ps := c.puts[id]
	delete(c.puts, id)
	c.mu.Unlock()
	if ps == nil {
		return
	}
	cerr := ps.f.Close()
	if ok && cerr != nil {
		ok = false
		emsg = cerr.Error()
	}
	c.reply(Msg{Type: "put_ok", ID: id, OK: boolPtr(ok), Size: ps.n, Error: emsg})
}

func (c *client) doCleanup(m *Msg) {
	c.mu.Lock()
	if c.cleaned {
		c.mu.Unlock()
		return
	}
	var killed []int
	for pid, p := range c.procs {
		killed = append(killed, pid)
		p.kill()
	}
	for id, p := range c.ptys {
		p.Kill()
		delete(c.ptys, id)
	}
	for id, ps := range c.puts {
		ps.f.Close()
		delete(c.puts, id)
	}
	c.cleaned = true
	c.mu.Unlock()
	// Only the agent itself is cleaned up: child processes, the agent binary, and
	// (on the relay) the target key. Shell history and the temp dir stay untouched.
	removed, deferred := c.removeSelf()
	note := ""
	if deferred {
		note = "agent binary delete scheduled via a short-lived cmd.exe helper"
	}
	c.reply(Msg{Type: "cleanup_report", ID: m.ID, OK: boolPtr(true), Killed: killed, Removed: removed, Message: note})
	time.Sleep(300 * time.Millisecond)
}

func currentUser() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	for _, k := range []string{"USER", "USERNAME", "LOGNAME"} {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return "unknown"
}
