package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const stateFileName = "state.json"

func stateDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = "."
	}
	return filepath.Join(home, ".rdbg")
}

func statePath() string { return filepath.Join(stateDir(), stateFileName) }

type State struct {
	Port           int       `json:"port"`
	AdminKey       string    `json:"admin_key"`
	Token          string    `json:"token"`
	PSK            string    `json:"psk,omitempty"`
	TunnelURL      string    `json:"tunnel_url,omitempty"`
	TunnelMode     string    `json:"tunnel_mode,omitempty"` // quick | named | none
	RelayPID       int       `json:"relay_pid"`
	CloudflaredPID int       `json:"cloudflared_pid,omitempty"`
	StartedAt      time.Time `json:"started_at"`
}

func loadState() (*State, error) {
	b, err := os.ReadFile(statePath())
	if err != nil {
		return nil, err
	}
	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func saveState(st *State) error {
	if err := os.MkdirAll(stateDir(), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	tmp := statePath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, statePath())
}

func removeState() { _ = os.Remove(statePath()) }

// removeStateIfMine removes the state file only when it still belongs to this host instance.
func removeStateIfMine(adminKey string) {
	if st, err := loadState(); err == nil && st.AdminKey == adminKey {
		removeState()
	}
}

func apiDo(st *State, method, path string, timeout time.Duration) (*http.Response, error) {
	req, err := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", st.Port, path), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Rdbg-Key", st.AdminKey)
	return (&http.Client{Timeout: timeout}).Do(req)
}

// controllerState resolves connection info for controller commands: state file first,
// with RDBG_PORT / RDBG_ADMIN_KEY env overrides (used against a containerised relay).
func controllerState() (*State, error) {
	st, err := loadState()
	if err != nil || st == nil {
		if key := os.Getenv("RDBG_ADMIN_KEY"); key != "" {
			st = &State{Port: envInt("RDBG_PORT", 8787), AdminKey: key}
		} else {
			return nil, errors.New("not running: start a session with `rdbg up` first")
		}
	}
	if v := os.Getenv("RDBG_PORT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			st.Port = n
		}
	}
	if v := os.Getenv("RDBG_ADMIN_KEY"); v != "" {
		st.AdminKey = v
	}
	if st.AdminKey == "" {
		return nil, errors.New("state file has no admin key; run `rdbg up` again")
	}
	return st, nil
}

// tokenBanner renders the bootstrap one-liners for one target. The psk is passed
// as a script argument so it never travels through the tunnel.
func tokenBanner(st *State, ti *TokenInfo) string {
	base := strings.TrimRight(st.TunnelURL, "/")
	if base == "" {
		base = "https://<your-tunnel-host>"
	}
	tok, psk, label := ti.Token, ti.PSK, ti.Label
	if tok == "" {
		tok = st.Token
	}
	if psk == "" {
		psk = st.PSK
	}
	if label == "" {
		label = "default"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "target %q  id %s  key %s   (key = encryption key, never sent through Cloudflare)\n\n", label, tok, psk)
	fmt.Fprintf(&b, "Linux/macOS:\n  curl -fsSL %s/s|sh -s -- %s\n\n", base, psk)
	fmt.Fprintf(&b, "Windows PowerShell:\n  $k='%s';iex(irm %s/p)\n\n", psk, base)
	return b.String()
}

func fullBanner(st *State, ti *TokenInfo) string {
	base := strings.TrimRight(st.TunnelURL, "/")
	var b strings.Builder
	fmt.Fprintf(&b, "rdbg is up — paste one line on each machine you want to debug\n\n")
	if base == "" {
		fmt.Fprintf(&b, "  tunnel : (set by your cloudflared ingress) — bootstrap paths below\n")
	} else {
		fmt.Fprintf(&b, "  tunnel : %s\n", base)
	}
	if st.TunnelMode == "named" {
		fmt.Fprintf(&b, "            (named tunnel hostname — Cloudflare public hostname forwards to this relay on port %d)\n", st.Port)
	}
	fmt.Fprintf(&b, "  admin  : http://127.0.0.1:%d (local only)   targets: rdbg token ls\n\n", st.Port)
	b.WriteString(tokenBanner(st, ti))
	fmt.Fprintf(&b, "More targets:  rdbg token add <name>   |   revoke one:  rdbg token rm <name>   |   reprint:  rdbg token one <name>\n")
	fmt.Fprintf(&b, "Next:  rdbg ls   |   rdbg exec <session> \"uname -a\"   |   rdbg cleanup <session>   |   rdbg down\n")
	return b.String()
}

// tokenForBanner selects the token to show when `rdbg up` reuses a running relay.
func tokenForBanner(st *State) *TokenInfo {
	fb := &TokenInfo{Token: st.Token, PSK: st.PSK, Label: "default"}
	list, err := apiTokens(st)
	if err != nil {
		return fb
	}
	if len(list) == 0 {
		// Every previous target was revoked/cleaned: mint a fresh default target.
		if ti, err := apiTokenAdd(st, ""); err == nil {
			return ti
		}
		return fb
	}
	for i := range list {
		if list[i].Token == st.Token {
			return &list[i]
		}
	}
	return &list[0]
}

func portFree(port int) bool {
	ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		return false
	}
	ln.Close()
	return true
}

func tailFile(path string, n int) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

func cmdUp(args []string) int {
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	port := fs.Int("port", 8787, "local relay port (admin surface, bound to 127.0.0.1)")
	hostname := fs.String("hostname", "", "public hostname of a named cloudflared tunnel (skips starting cloudflared)")
	bind := fs.String("bind", "127.0.0.1", "extra bind address for the relay (e.g. a tailnet IP a named tunnel targets)")
	foreground := fs.Bool("foreground", false, "run in the foreground instead of backgrounding")
	adminKey := fs.String("admin-key", "", "admin key (generated if empty; internal)")
	psk := fs.String("psk", "", "target key (generated if empty; internal)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *foreground {
		return runHost(*port, *bind, *adminKey, *psk, *hostname, true, true)
	}

	// Idempotent: if a healthy host is already running, show its banner again.
	if st, err := loadState(); err == nil && st.Port != 0 {
		if resp, err := apiDo(st, "GET", "/api/sessions", 2*time.Second); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				fmt.Print(fullBanner(st, tokenForBanner(st)))
				fmt.Println("(reusing the running session; `rdbg down` stops it)")
				return 0
			}
		}
		removeState()
	}

	key := *adminKey
	if key == "" {
		key = randomHex(16)
	}
	pskVal := *psk
	if pskVal == "" {
		pskVal = newTargetKey()
	}
	p := *port
	for i := 0; i < 20; i++ {
		if portFree(p) {
			break
		}
		p++
	}
	if err := os.MkdirAll(stateDir(), 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "rdbg: %v\n", err)
		return 1
	}
	logPath := filepath.Join(stateDir(), "relay.log")
	logf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		fmt.Fprintf(os.Stderr, "rdbg: %v\n", err)
		return 1
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "rdbg: %v\n", err)
		return 1
	}
	childArgs := []string{"up", "--foreground", "--port", strconv.Itoa(p), "--admin-key", key, "--psk", pskVal, "--bind", *bind}
	if *hostname != "" {
		childArgs = append(childArgs, "--hostname", *hostname)
	}
	cmd := exec.Command(exe, childArgs...)
	cmd.Stdout = logf
	cmd.Stderr = logf
	detachProc(cmd)
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "rdbg: start host: %v\n", err)
		return 1
	}
	logf.Close()
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-exited:
			fmt.Fprintf(os.Stderr, "rdbg: host exited early: %v\n--- %s ---\n%s\n", err, logPath, tailFile(logPath, 30))
			return 1
		case <-time.After(150 * time.Millisecond):
		}
		if st, err := loadState(); err == nil && st.AdminKey == key && st.TunnelURL != "" {
			fmt.Print(fullBanner(st, tokenForBanner(st)))
			return 0
		}
	}
	fmt.Fprintf(os.Stderr, "rdbg: timed out waiting for tunnel URL; see %s\n%s\n", logPath, tailFile(logPath, 30))
	return 1
}

// runHost runs the relay (+ cloudflared quick tunnel unless hostname is set).
func runHost(port int, bind, adminKey, psk, hostname string, useState, useCloudflared bool) int {
	if adminKey == "" {
		adminKey = randomHex(16)
	}
	if psk == "" {
		psk = newTargetKey()
	}
	token := deriveToken(psk)
	initial := &TokenInfo{Token: token, PSK: psk, Label: "default", CreatedAt: time.Now()}
	rl := newRelay(adminKey, hostname, initial)
	handler := rl.routes()
	// The local controller always uses 127.0.0.1; a named tunnel that targets the
	// tailnet/LAN address gets an extra listener on --bind (e.g. 100.x tailnet IP).
	binds := []string{"127.0.0.1"}
	if bind != "" && bind != "127.0.0.1" {
		if bind == "0.0.0.0" || bind == "::" {
			binds = []string{bind}
		} else {
			binds = append(binds, bind)
		}
	}
	var listeners []net.Listener
	for _, b := range binds {
		ln, err := net.Listen("tcp", net.JoinHostPort(b, strconv.Itoa(port)))
		if err != nil {
			for _, l := range listeners {
				l.Close()
			}
			fmt.Fprintf(os.Stderr, "rdbg: listen %s: %v\n", b, err)
			return 1
		}
		listeners = append(listeners, ln)
		log.Printf("relay listening on %s", ln.Addr())
	}
	srv := &http.Server{Handler: handler}
	for _, ln := range listeners {
		go func(l net.Listener) { _ = srv.Serve(l) }(ln)
	}

	st := &State{Port: port, AdminKey: adminKey, Token: token, PSK: psk, RelayPID: os.Getpid(), StartedAt: time.Now(), TunnelMode: "none"}
	if useCloudflared {
		if hostname != "" {
			st.TunnelURL = "https://" + hostname
			st.TunnelMode = "named"
		} else {
			u, cf, err := startCloudflared(port)
			if err != nil {
				fmt.Fprintf(os.Stderr, "rdbg: %v\n", err)
				srv.Close()
				return 1
			}
			st.TunnelURL = u
			st.TunnelMode = "quick"
			st.CloudflaredPID = cf.Process.Pid
			rl.cfCmd = cf
		}
	}
	if useState {
		if err := saveState(st); err != nil {
			log.Printf("state: %v", err)
		}
	}
	log.Printf("rdbg ready: %s", st.TunnelURL)
	fmt.Print(fullBanner(st, initial))

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	select {
	case <-sigCh:
	case <-rl.shutdownCh:
	}
	log.Printf("shutting down")
	if rl.cfCmd != nil && rl.cfCmd.Process != nil {
		_ = rl.cfCmd.Process.Kill()
	}
	rl.CloseAll()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
	if useState {
		removeStateIfMine(adminKey)
	}
	return 0
}

func cmdServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	port := fs.Int("port", envInt("RDBG_PORT", 8787), "listen port")
	bind := fs.String("bind", "0.0.0.0", "bind address")
	key := fs.String("key", os.Getenv("RDBG_ADMIN_KEY"), "admin key (or RDBG_ADMIN_KEY)")
	psk := fs.String("psk", os.Getenv("RDBG_PSK"), "target key (or RDBG_PSK; generated if empty)")
	publicURL := fs.String("public-url", os.Getenv("RDBG_PUBLIC_URL"), "public base URL, only used to print one-liners")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *key == "" {
		fmt.Fprintln(os.Stderr, "rdbg serve: --key or RDBG_ADMIN_KEY is required")
		return 2
	}
	if *psk == "" {
		*psk = newTargetKey()
	}
	token := deriveToken(*psk)
	st := &State{Port: *port, AdminKey: *key, Token: token, PSK: *psk, TunnelURL: *publicURL, TunnelMode: "none"}
	fmt.Print(fullBanner(st, &TokenInfo{Token: token, PSK: *psk, Label: "default"}))
	return runHost(*port, *bind, *key, *psk, "", false, false)
}

func cmdDown(args []string) int {
	fs := flag.NewFlagSet("down", flag.ContinueOnError)
	force := fs.Bool("force", false, "stop even if sessions are still connected")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	st, err := loadState()
	if err != nil {
		fmt.Println("rdbg: not running")
		return 0
	}
	if !*force {
		if resp, err := apiDo(st, "GET", "/api/sessions", 3*time.Second); err == nil {
			body, _ := readAllClose(resp)
			if resp.StatusCode == http.StatusOK {
				if n := countSessions(body); n > 0 {
					fmt.Fprintf(os.Stderr, "rdbg: %d session(s) still connected — run `rdbg cleanup <session>` first, or pass --force\n", n)
					return 1
				}
			}
		}
	}
	if resp, err := apiDo(st, "POST", "/api/shutdown", 3*time.Second); err == nil {
		resp.Body.Close()
	}
	for i := 0; i < 30; i++ {
		if _, err := os.Stat(statePath()); err != nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	// Force-kill leftovers if the graceful path did not finish.
	if st2, err := loadState(); err == nil {
		killPID(st2.CloudflaredPID)
		killPID(st2.RelayPID)
		removeState()
	}
	fmt.Println("rdbg: stopped")
	return 0
}

func countSessions(body []byte) int {
	var list []Session
	if err := json.Unmarshal(body, &list); err != nil {
		return 0
	}
	return len(list)
}

func killPID(pid int) {
	if pid <= 0 {
		return
	}
	if p, err := os.FindProcess(pid); err == nil {
		_ = p.Kill()
	}
}

type cfState struct {
	mu    sync.Mutex
	url   string
	lines []string
	done  bool
}

func (s *cfState) snapshot() (string, bool, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.url, s.done, strings.Join(s.lines, "\n")
}

func startCloudflared(port int) (string, *exec.Cmd, error) {
	path, err := exec.LookPath("cloudflared")
	if err != nil {
		return "", nil, errors.New("cloudflared not found in PATH — install it (https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/) or use --hostname with a named tunnel")
	}
	cmd := exec.Command(path, "tunnel", "--no-autoupdate", "--url", fmt.Sprintf("http://127.0.0.1:%d", port))
	pr, err := cmd.StderrPipe()
	if err != nil {
		return "", nil, err
	}
	if err := cmd.Start(); err != nil {
		return "", nil, err
	}
	st := &cfState{}
	re := regexp.MustCompile(`https://[a-zA-Z0-9-]+\.trycloudflare\.com`)
	go func() {
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			line := sc.Text()
			st.mu.Lock()
			st.lines = append(st.lines, line)
			if len(st.lines) > 40 {
				st.lines = st.lines[len(st.lines)-40:]
			}
			if u := re.FindString(line); u != "" && st.url == "" {
				st.url = u
				log.Printf("cloudflared tunnel: %s", u)
			}
			st.mu.Unlock()
		}
		werr := cmd.Wait()
		st.mu.Lock()
		st.done = true
		if werr != nil {
			st.lines = append(st.lines, "cloudflared exited: "+werr.Error())
		}
		st.mu.Unlock()
	}()
	deadline := time.Now().Add(35 * time.Second)
	for time.Now().Before(deadline) {
		u, done, tail := st.snapshot()
		if u != "" {
			return u, cmd, nil
		}
		if done {
			return "", nil, fmt.Errorf("cloudflared exited before a tunnel URL appeared:\n%s", tail)
		}
		time.Sleep(150 * time.Millisecond)
	}
	_ = cmd.Process.Kill()
	_, _, tail := st.snapshot()
	return "", nil, fmt.Errorf("timed out waiting for cloudflared tunnel URL:\n%s", tail)
}
