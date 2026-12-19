package main

import (
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

//go:embed all:dist
var distFS embed.FS

var upgrader = websocket.Upgrader{
	ReadBufferSize:  64 * 1024,
	WriteBufferSize: 64 * 1024,
	// Non-browser clients only; the control endpoint is additionally protected
	// by a secret header that browsers cannot set cross-origin.
	CheckOrigin: func(r *http.Request) bool { return true },
}

type wsConn struct {
	ws *websocket.Conn
	mu sync.Mutex
}

func (c *wsConn) send(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.raw(b)
}

func (c *wsConn) raw(b []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	_ = c.ws.SetWriteDeadline(time.Now().Add(30 * time.Second))
	return c.ws.WriteMessage(websocket.TextMessage, b)
}

func (c *wsConn) rawBinary(b []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	_ = c.ws.SetWriteDeadline(time.Now().Add(30 * time.Second))
	return c.ws.WriteMessage(websocket.BinaryMessage, b)
}

func (c *wsConn) ping() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ws.WriteControl(websocket.PingMessage, nil, time.Now().Add(10*time.Second))
}

func (c *wsConn) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	_ = c.ws.Close()
}

// TokenInfo describes one target: its URL token (capability to reach the
// bootstrap and to open /ws/client) and its own psk (key material handed out
// only inside the one-liner, never through the tunnel).
type TokenInfo struct {
	Token     string    `json:"token"`
	PSK       string    `json:"psk"`
	Label     string    `json:"label"`
	CreatedAt time.Time `json:"created_at"`
	Sessions  int       `json:"sessions,omitempty"`
}

type Session struct {
	ID          string    `json:"id"`
	Token       string    `json:"-"`
	Label       string    `json:"label"`
	OS          string    `json:"os"`
	Arch        string    `json:"arch"`
	Hostname    string    `json:"hostname"`
	User        string    `json:"user"`
	PID         int       `json:"pid"`
	Exe         string    `json:"exe"`
	Version     string    `json:"version"`
	ConnectedAt time.Time `json:"connected_at"`

	fc          *frameConn
	controllers map[*wsConn]struct{}
}

type Relay struct {
	adminKey   string
	hostname   string
	shutdownCh chan struct{}
	cfCmd      *exec.Cmd

	mu       sync.Mutex
	tokens   map[string]*TokenInfo
	sessions map[string]*Session
}

func newRelay(adminKey, hostname string, initial *TokenInfo) *Relay {
	rl := &Relay{
		adminKey:   adminKey,
		hostname:   hostname,
		shutdownCh: make(chan struct{}),
		tokens:     map[string]*TokenInfo{},
		sessions:   map[string]*Session{},
	}
	if initial != nil {
		rl.tokens[initial.Token] = initial
	}
	return rl
}

func (rl *Relay) tokenInfo(t string) *TokenInfo {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	return rl.tokens[t]
}

func (rl *Relay) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok\n") })
	mux.HandleFunc("/ws/client", rl.handleClientWS)
	mux.HandleFunc("/ws/control", rl.handleControlWS)
	mux.HandleFunc("/api/sessions", rl.admin(rl.handleSessions))
	mux.HandleFunc("/api/sessions/revoke", rl.admin(rl.handleRevoke))
	mux.HandleFunc("/api/tokens", rl.admin(rl.handleTokens))
	mux.HandleFunc("/api/tokens/revoke", rl.admin(rl.handleTokenRevoke))
	mux.HandleFunc("/api/shutdown", rl.admin(rl.handleShutdown))
	// Bootstrap scripts and agent binaries are public and carry no secrets: the
	// one-liner passes the per-target key directly to the script.
	mux.HandleFunc("/s", rl.handleSh)
	mux.HandleFunc("/p", rl.handlePs)
	mux.HandleFunc("/i.sh", rl.handleSh)
	mux.HandleFunc("/i.ps1", rl.handlePs)
	mux.HandleFunc("/bin/", rl.handleBin)
	return mux
}

func (rl *Relay) admin(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !localOnly(r) {
			http.Error(w, "admin endpoints are local-only", http.StatusForbidden)
			return
		}
		if r.Header.Get("X-Rdbg-Key") != rl.adminKey {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		h(w, r)
	}
}

// localOnly rejects requests that arrived through cloudflared (which sets these headers).
func localOnly(r *http.Request) bool {
	return r.Header.Get("CF-Connecting-IP") == "" &&
		r.Header.Get("X-Forwarded-For") == "" &&
		r.Header.Get("Cf-Warp-Tag-Id") == ""
}

func pingLoop(c *wsConn, stop <-chan struct{}) {
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			if err := c.ping(); err != nil {
				return
			}
		case <-stop:
			return
		}
	}
}

func (rl *Relay) handleClientWS(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	ti := rl.tokenInfo(token)
	if token == "" || ti == nil {
		http.Error(w, "invalid or expired token", http.StatusUnauthorized)
		return
	}
	aead, err := newAEAD(ti.PSK, token)
	if err != nil {
		http.Error(w, "relay has no key for this token", http.StatusInternalServerError)
		return
	}
	ws, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	conn := &wsConn{ws: ws}
	fc := &frameConn{ws: conn, aead: aead}
	ws.SetReadLimit(64 << 20)
	_ = ws.SetReadDeadline(time.Now().Add(30 * time.Second))
	data, err := fc.read()
	if err != nil {
		// Undecryptable or plaintext first frame (wrong key / legacy client).
		_ = ws.WriteControl(websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.ClosePolicyViolation, "handshake failed"),
			time.Now().Add(2*time.Second))
		conn.close()
		return
	}
	var hello Msg
	if err := json.Unmarshal(data, &hello); err != nil || hello.Type != "hello" || hello.Token != token {
		_ = fc.send(Msg{Type: "error", Error: "bad hello"})
		conn.close()
		return
	}
	sess := &Session{
		ID: randomHex(4), Token: token, Label: ti.Label, OS: hello.OS, Arch: hello.Arch,
		Hostname: hello.Hostname, User: hello.User, PID: hello.PID, Exe: hello.Exe,
		Version: hello.Version, ConnectedAt: time.Now(), fc: fc,
		controllers: map[*wsConn]struct{}{},
	}
	rl.mu.Lock()
	var stale *Session
	for id, s := range rl.sessions {
		if s.Token == token && s.PID == sess.PID && s.Hostname == sess.Hostname && s.ID != sess.ID {
			stale = s
			delete(rl.sessions, id)
		}
	}
	rl.sessions[sess.ID] = sess
	rl.mu.Unlock()
	if stale != nil {
		rl.dropSession(stale, true)
	}
	if err := fc.send(Msg{Type: "hello_ok", Session: sess.ID}); err != nil {
		rl.dropSession(sess, false)
		return
	}
	log.Printf("[%s] client connected: target=%s %s/%s host=%s user=%s pid=%d", sess.ID, sess.Label, hello.OS, hello.Arch, hello.Hostname, hello.User, hello.PID)

	_ = ws.SetReadDeadline(time.Now().Add(75 * time.Second))
	ws.SetPongHandler(func(string) error {
		_ = ws.SetReadDeadline(time.Now().Add(75 * time.Second))
		return nil
	})
	stop := make(chan struct{})
	go pingLoop(conn, stop)

	for {
		plain, err := fc.read()
		if err != nil {
			log.Printf("[%s] client disconnected: %v", sess.ID, err)
			break
		}
		_ = ws.SetReadDeadline(time.Now().Add(75 * time.Second))
		rl.fanout(sess, plain)
		var head struct {
			Type string `json:"type"`
		}
		_ = json.Unmarshal(plain, &head)
		if head.Type == "cleanup_report" {
			// Revoke this target's token unless another live session still shares it.
			rl.mu.Lock()
			shared := false
			for id, s := range rl.sessions {
				if id != sess.ID && s.Token == token {
					shared = true
				}
			}
			if !shared {
				delete(rl.tokens, token)
			}
			rl.mu.Unlock()
			log.Printf("[%s] cleanup reported; target=%s token revoked=%v", sess.ID, sess.Label, !shared)
		}
	}
	close(stop)
	rl.dropSession(sess, true)
}

func (rl *Relay) fanout(sess *Session, data []byte) {
	rl.mu.Lock()
	targets := make([]*wsConn, 0, len(sess.controllers))
	for c := range sess.controllers {
		targets = append(targets, c)
	}
	rl.mu.Unlock()
	for _, c := range targets {
		if err := c.raw(data); err != nil {
			c.close()
		}
	}
}

func (rl *Relay) dropSession(sess *Session, notify bool) {
	rl.mu.Lock()
	if cur, ok := rl.sessions[sess.ID]; ok && cur == sess {
		delete(rl.sessions, sess.ID)
	}
	ctrls := make([]*wsConn, 0, len(sess.controllers))
	for c := range sess.controllers {
		ctrls = append(ctrls, c)
	}
	sess.controllers = map[*wsConn]struct{}{}
	rl.mu.Unlock()
	if sess.fc != nil {
		sess.fc.ws.close()
	}
	if notify {
		b, _ := json.Marshal(Msg{Type: "session_closed", Session: sess.ID})
		for _, c := range ctrls {
			_ = c.raw(b)
			c.close()
		}
	}
}

func (rl *Relay) handleControlWS(w http.ResponseWriter, r *http.Request) {
	if !localOnly(r) {
		http.Error(w, "admin endpoints are local-only", http.StatusForbidden)
		return
	}
	if r.Header.Get("X-Rdbg-Key") != rl.adminKey {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	sid := r.URL.Query().Get("session")
	rl.mu.Lock()
	sess := rl.sessions[sid]
	rl.mu.Unlock()
	if sess == nil {
		http.Error(w, "no such session", http.StatusNotFound)
		return
	}
	ws, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	ctrl := &wsConn{ws: ws}
	rl.mu.Lock()
	if cur := rl.sessions[sid]; cur != sess {
		rl.mu.Unlock()
		ctrl.close()
		return
	}
	sess.controllers[ctrl] = struct{}{}
	rl.mu.Unlock()
	defer func() {
		rl.mu.Lock()
		delete(sess.controllers, ctrl)
		rl.mu.Unlock()
		ctrl.close()
	}()
	ws.SetReadLimit(64 << 20)
	_ = ws.SetReadDeadline(time.Now().Add(75 * time.Second))
	ws.SetPongHandler(func(string) error {
		_ = ws.SetReadDeadline(time.Now().Add(75 * time.Second))
		return nil
	})
	stop := make(chan struct{})
	defer close(stop)
	go pingLoop(ctrl, stop)
	for {
		_, data, err := ws.ReadMessage()
		if err != nil {
			return
		}
		_ = ws.SetReadDeadline(time.Now().Add(75 * time.Second))
		// Controller traffic is local (127.0.0.1); it goes to the agent encrypted.
		if err := sess.fc.sendRaw(data); err != nil {
			return
		}
	}
}

func (rl *Relay) handleSessions(w http.ResponseWriter, r *http.Request) {
	rl.mu.Lock()
	list := make([]*Session, 0, len(rl.sessions))
	for _, s := range rl.sessions {
		list = append(list, s)
	}
	rl.mu.Unlock()
	sort.Slice(list, func(i, j int) bool { return list[i].ConnectedAt.Before(list[j].ConnectedAt) })
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(list)
}

func (rl *Relay) handleRevoke(w http.ResponseWriter, r *http.Request) {
	sid := r.URL.Query().Get("session")
	rl.mu.Lock()
	sess := rl.sessions[sid]
	if sess != nil {
		delete(rl.sessions, sid)
		shared := false
		for id, s := range rl.sessions {
			if id != sid && s.Token == sess.Token {
				shared = true
			}
		}
		if !shared {
			delete(rl.tokens, sess.Token)
		}
	}
	rl.mu.Unlock()
	if sess != nil {
		rl.dropSession(sess, true)
	}
	io.WriteString(w, "ok\n")
}

// handleTokens: GET -> list targets; POST ?label=name -> create a per-target token + key.
func (rl *Relay) handleTokens(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		rl.mu.Lock()
		counts := map[string]int{}
		for _, s := range rl.sessions {
			counts[s.Token]++
		}
		list := make([]TokenInfo, 0, len(rl.tokens))
		for _, ti := range rl.tokens {
			c := *ti
			c.Sessions = counts[ti.Token]
			list = append(list, c)
		}
		rl.mu.Unlock()
		sort.Slice(list, func(i, j int) bool {
			if list[i].CreatedAt.Equal(list[j].CreatedAt) {
				return list[i].Label < list[j].Label
			}
			return list[i].CreatedAt.Before(list[j].CreatedAt)
		})
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(list)
	case http.MethodPost:
		label := strings.TrimSpace(r.URL.Query().Get("label"))
		if label == "" {
			label = "target-" + randomHex(2)
		}
		if len(label) > 40 || strings.ContainsAny(label, " \t\r\n\"'<>\\/") {
			http.Error(w, "invalid label (max 40 chars, no spaces, quotes or slashes)", http.StatusBadRequest)
			return
		}
		rl.mu.Lock()
		for _, ti := range rl.tokens {
			if ti.Label == label {
				rl.mu.Unlock()
				http.Error(w, "a target with that label already exists", http.StatusConflict)
				return
			}
		}
		psk := newTargetKey()
		ti := &TokenInfo{Token: deriveToken(psk), PSK: psk, Label: label, CreatedAt: time.Now()}
		rl.tokens[ti.Token] = ti
		rl.mu.Unlock()
		log.Printf("target added: label=%s token=%s…", label, ti.Token[:8])
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ti)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleTokenRevoke: POST ?token=<token>|?label=<label> -> revoke that target only,
// closing the sessions connected with it.
func (rl *Relay) handleTokenRevoke(w http.ResponseWriter, r *http.Request) {
	key := r.URL.Query().Get("token")
	if key == "" {
		key = r.URL.Query().Get("label")
	}
	rl.mu.Lock()
	var found *TokenInfo
	for tok, ti := range rl.tokens {
		if key != "" && (tok == key || ti.Label == key) {
			found = ti
			break
		}
	}
	if found == nil {
		rl.mu.Unlock()
		http.Error(w, "no such target or token", http.StatusNotFound)
		return
	}
	delete(rl.tokens, found.Token)
	var dropped []*Session
	for id, s := range rl.sessions {
		if s.Token == found.Token {
			dropped = append(dropped, s)
			delete(rl.sessions, id)
		}
	}
	rl.mu.Unlock()
	for _, s := range dropped {
		rl.dropSession(s, true)
	}
	log.Printf("target revoked: label=%s sessions_closed=%d", found.Label, len(dropped))
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok": true, "label": found.Label, "token": found.Token, "sessions_closed": len(dropped),
	})
}

func (rl *Relay) handleShutdown(w http.ResponseWriter, r *http.Request) {
	io.WriteString(w, "bye\n")
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	select {
	case <-rl.shutdownCh:
	default:
		close(rl.shutdownCh)
	}
}

func (rl *Relay) CloseAll() {
	rl.mu.Lock()
	var conns []*wsConn
	for _, s := range rl.sessions {
		if s.fc != nil {
			conns = append(conns, s.fc.ws)
		}
		for c := range s.controllers {
			conns = append(conns, c)
		}
	}
	rl.sessions = map[string]*Session{}
	rl.mu.Unlock()
	for _, c := range conns {
		c.close()
	}
}

func (rl *Relay) handleSh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	io.WriteString(w, shScript(publicBase(r)))
}

func (rl *Relay) handlePs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	io.WriteString(w, psScript(publicBase(r)))
}

func (rl *Relay) handleBin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	bits := strings.Split(strings.TrimPrefix(r.URL.Path, "/bin/"), "/")
	if len(bits) != 2 {
		http.NotFound(w, r)
		return
	}
	goos, goarch := bits[0], bits[1]
	okOS := goos == "linux" || goos == "darwin" || goos == "windows"
	okArch := goarch == "amd64" || goarch == "arm64" ||
		(goos == "linux" && (goarch == "arm" || goarch == "mips" || goarch == "mipsle"))
	if !okOS || !okArch {
		http.NotFound(w, r)
		return
	}
	name := fmt.Sprintf("dist/rdbg-%s-%s", goos, goarch)
	if goos == "windows" {
		name += ".exe"
	}
	data, err := distFS.ReadFile(name)
	if err != nil {
		http.Error(w, "binary not bundled in this build", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data)
}

func publicBase(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil || r.Header.Get("CF-Connecting-IP") != "" || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	host := r.Host
	if fh := r.Header.Get("X-Forwarded-Host"); fh != "" {
		host = fh
	}
	return scheme + "://" + host
}

// shScript is the Linux/macOS bootstrap. It is public and contains no secrets: the
// per-target key arrives as the first argument (sh -s -- <key>).
func shScript(base string) string {
	return fmt.Sprintf(`#!/bin/sh
# rdbg debug agent bootstrap — use only on machines you are authorized to debug.
# The key arrives as the first argument (sh -s -- <key>) and is never fetched
# through the tunnel. This script contains no secrets.
set -e
RDBG_BASE='%s'
RDBG_PSK="${1:-}"
unset RDBG_TOKEN
if [ -z "$RDBG_PSK" ]; then
  echo "rdbg: missing key — use the full one-liner (curl …/s | sh -s -- <key>)" >&2
  exit 2
fi
case "$(uname -s)" in
  Linux|linux) os=linux;;
  Darwin|darwin) os=darwin;;
  *) echo "rdbg: unsupported OS: $(uname -s)" >&2; exit 1;;
esac
arch=$(uname -m)
case "$arch" in
  x86_64|amd64) arch=amd64;;
  aarch64|arm64) arch=arm64;;
  armv7l|armv7|armv8l|arm) arch=arm;;
  mips|mipsel)
    # Linux reports "mips" for both endiannesses. OpenWrt's /etc/openwrt_release carries
    # the real target (mipsel_24kc vs mips_24kc); otherwise read the ELF EI_DATA byte of
    # /bin/sh (1 = little, 2 = big). The downloaded binary is smoke-tested below anyway.
    da=$(grep -m1 '^DISTRIB_ARCH=' /etc/openwrt_release 2>/dev/null | cut -d"'" -f2)
    case "$da" in
      mipsel*) arch=mipsle;;
      mips*) arch=mips;;
      *)
        e=$( (od -An -tu1 -j5 -N1 /bin/sh 2>/dev/null || hexdump -s 5 -n 1 -d /bin/sh 2>/dev/null) | tr -cd '0-9')
        if [ "$e" = "1" ]; then arch=mipsle; else arch=mips; fi;;
    esac;;
  *) echo "rdbg: unsupported arch: $arch" >&2; exit 1;;
esac
dir="${TMPDIR:-/tmp}/.rdbg-$RDBG_PSK"
mkdir -p "$dir"
bin="$dir/rdbg"
url="$RDBG_BASE/bin/$os/$arch"
dl() { # dl <url> <out>
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$1" -o "$2"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$2" "$1"
  elif command -v uclient-fetch >/dev/null 2>&1; then
    uclient-fetch -q -O "$2" "$1"
  elif command -v busybox >/dev/null 2>&1; then
    busybox wget -qO "$2" "$1"
  else
    echo "rdbg: no download tool found (curl, wget, uclient-fetch or busybox)" >&2
    exit 1
  fi
}
dl "$url" "$bin"
chmod 700 "$bin"
# Smoke-test the downloaded agent: a wrong-arch/endian binary fails with ENOEXEC (or
# SIGILL on no-FPU CPUs). For MIPS, retry the other endianness once.
if ! "$bin" version >/dev/null 2>&1; then
  alt=""
  if [ "$arch" = mips ]; then alt=mipsle; elif [ "$arch" = mipsle ]; then alt=mips; fi
  if [ -n "$alt" ]; then
    echo "rdbg: $arch agent did not run on this system; retrying $alt" >&2
    dl "$RDBG_BASE/bin/$os/$alt" "$bin"
    chmod 700 "$bin"
  fi
fi
if ! "$bin" version >/dev/null 2>&1; then
  echo "rdbg: the agent for $os/$arch cannot run on this system" >&2
  exit 1
fi
if command -v nohup >/dev/null 2>&1; then
  set -- nohup
else
  set --
fi
# Low-RAM routers (e.g. 64 MB): keep the Go runtime's heap limit tight.
mem_kb=$(awk '/^MemTotal:/{print $2}' /proc/meminfo 2>/dev/null || echo 0)
if [ "${mem_kb:-0}" -lt 262144 ] 2>/dev/null; then
  export GOMEMLIMIT=10MiB GOGC=50
fi
RDBG_PSK="$RDBG_PSK" "$@" "$bin" connect --server "$RDBG_BASE" >>"$dir/client.log" 2>&1 &
pid=$!
sleep 2
if grep -q "connected to" "$dir/client.log" 2>/dev/null; then
  echo "rdbg: agent running (pid $pid)"
elif [ -s "$dir/client.log" ]; then
  echo "rdbg: agent started (pid $pid) but has not connected yet; log so far:" >&2
  tail -n 4 "$dir/client.log" >&2
else
  echo "rdbg: agent running (pid $pid)"
fi
`, base)
}

// psScript is the Windows bootstrap. It is public and contains no secrets: the
// per-target key comes from the $k variable (short one-liner), a scriptblock
// argument, or the RDBG_PSK environment variable.
func psScript(base string) string {
	return fmt.Sprintf(`# rdbg debug agent bootstrap — use only on machines you are authorized to debug.
# The key comes from the $k variable (short one-liner) or a scriptblock argument
# and is never fetched through the tunnel. This script contains no secrets.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$base = '%s'
$key = $null
if ($k) { $key = [string]$k }
elseif ($args -and $args.Count -gt 0) { $key = [string]$args[0] }
elseif ($env:RDBG_PSK) { $key = [string]$env:RDBG_PSK }
if (-not $key) { throw 'rdbg: missing key - use the full one-liner' }
Remove-Item Env:RDBG_TOKEN -ErrorAction SilentlyContinue
$arch = 'amd64'
if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64' -or $env:PROCESSOR_ARCHITEW6432 -eq 'ARM64') { $arch = 'arm64' }
$dir = Join-Path $env:TEMP ('.rdbg-' + $key)
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$exe = Join-Path $dir 'rdbg.exe'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Invoke-WebRequest -UseBasicParsing -Uri ($base + '/bin/windows/' + $arch) -OutFile $exe
$env:RDBG_PSK = $key
$cargs = @('connect','--server',$base)
# Tie the agent's lifetime to this PowerShell window: closing it triggers cleanup.
# (When the one-liner is run through a transient "-c" wrapper we cannot watch it.)
$wpid = $PID
if ([Environment]::CommandLine -match ' -c') { $wpid = 0 }
if ($wpid) { $cargs += @('--watch-pid', "$wpid") }
Start-Process -FilePath $exe -ArgumentList $cargs -WindowStyle Hidden
Write-Output 'rdbg: agent running'
`, base)
}
