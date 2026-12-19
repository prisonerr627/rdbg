package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"text/tabwriter"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/term"
)

func readAllClose(resp *http.Response) ([]byte, error) {
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

func apiErr(resp *http.Response) error {
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	msg := strings.TrimSpace(string(b))
	if msg == "" {
		msg = resp.Status
	}
	return errors.New(msg)
}

func dialControl(st *State, sid string) (*websocket.Conn, error) {
	u := fmt.Sprintf("ws://127.0.0.1:%d/ws/control?session=%s", st.Port, url.QueryEscape(sid))
	h := http.Header{"X-Rdbg-Key": []string{st.AdminKey}}
	d := websocket.Dialer{HandshakeTimeout: 10 * time.Second, Proxy: nil}
	conn, resp, err := d.Dial(u, h)
	if err != nil {
		if resp != nil {
			switch resp.StatusCode {
			case http.StatusNotFound:
				return nil, fmt.Errorf("no such session %q (see `rdbg ls`)", sid)
			case http.StatusUnauthorized, http.StatusForbidden:
				return nil, errors.New("relay rejected the admin key (is the relay running on the expected port?)")
			}
		}
		return nil, err
	}
	return conn, nil
}

func cmdLs(args []string) int {
	fs := flag.NewFlagSet("ls", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print raw JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	st, err := controllerState()
	if err != nil {
		fmt.Fprintf(os.Stderr, "rdbg: %v\n", err)
		return 1
	}
	resp, err := apiDo(st, "GET", "/api/sessions", 10*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "rdbg: relay unreachable: %v\n", err)
		return 1
	}
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "rdbg: %v\n", apiErr(resp))
		return 1
	}
	body, _ := readAllClose(resp)
	if *asJSON {
		os.Stdout.Write(body)
		return 0
	}
	var list []Session
	_ = json.Unmarshal(body, &list)
	if len(list) == 0 {
		fmt.Println("no active sessions")
		return 0
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "SESSION	TARGET	PLATFORM	HOST	USER	PID	CONNECTED	EXE")
	for _, s := range list {
		label := s.Label
		if label == "" {
			label = "-"
		}
		fmt.Fprintf(w, "%s	%s	%s/%s	%s	%s	%d	%s	%s\n", s.ID, label, s.OS, s.Arch, s.Hostname, s.User, s.PID, shortDur(time.Since(s.ConnectedAt)), s.Exe)
	}
	_ = w.Flush()
	return 0
}

// ---- per-target token API helpers ----

func apiTokens(st *State) ([]TokenInfo, error) {
	resp, err := apiDo(st, "GET", "/api/tokens", 10*time.Second)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, apiErr(resp)
	}
	body, err := readAllClose(resp)
	if err != nil {
		return nil, err
	}
	var list []TokenInfo
	if err := json.Unmarshal(body, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func apiTokenAdd(st *State, label string) (*TokenInfo, error) {
	resp, err := apiDo(st, "POST", "/api/tokens?label="+url.QueryEscape(label), 10*time.Second)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, apiErr(resp)
	}
	body, err := readAllClose(resp)
	if err != nil {
		return nil, err
	}
	var ti TokenInfo
	if err := json.Unmarshal(body, &ti); err != nil {
		return nil, err
	}
	return &ti, nil
}

func isHex(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func apiTokenRevoke(st *State, key string) (map[string]any, error) {
	params := url.Values{}
	if len(key) == 32 && isHex(key) {
		params.Set("token", key)
	} else {
		params.Set("label", key)
	}
	resp, err := apiDo(st, "POST", "/api/tokens/revoke?"+params.Encode(), 10*time.Second)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, apiErr(resp)
	}
	body, err := readAllClose(resp)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func findToken(st *State, key string) (*TokenInfo, error) {
	list, err := apiTokens(st)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].Label == key || list[i].Token == key {
			return &list[i], nil
		}
	}
	return nil, fmt.Errorf("no target with label or token %q (see `rdbg token ls`)", key)
}

func cmdToken(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: rdbg token add [label] | ls [-show] | one <label|token> | rm <label|token>")
		return 2
	}
	sub := args[0]
	st, err := controllerState()
	if err != nil {
		fmt.Fprintf(os.Stderr, "rdbg: %v\n", err)
		return 1
	}
	switch sub {
	case "add", "new":
		label := ""
		if len(args) > 1 {
			label = args[1]
		}
		ti, err := apiTokenAdd(st, label)
		if err != nil {
			fmt.Fprintf(os.Stderr, "rdbg token add: %v\n", err)
			return 1
		}
		fmt.Printf("added target %q\n\n", ti.Label)
		fmt.Print(tokenBanner(st, ti))
		return 0
	case "ls", "list":
		show := false
		for _, a := range args[1:] {
			if a == "-show" || a == "--show" {
				show = true
			}
		}
		list, err := apiTokens(st)
		if err != nil {
			fmt.Fprintf(os.Stderr, "rdbg token ls: %v\n", err)
			return 1
		}
		if len(list) == 0 {
			fmt.Println("no targets (add one with `rdbg token add <name>`)")
			return 0
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "LABEL	TOKEN	KEY	SESSIONS	CREATED")
		for _, ti := range list {
			tok, key := ti.Token, ti.PSK
			if !show {
				tok = ti.Token[:8] + "…"
				key = ti.PSK[:6] + "…"
			}
			fmt.Fprintf(w, "%s	%s	%s	%d	%s ago\n", ti.Label, tok, key, ti.Sessions, shortDur(time.Since(ti.CreatedAt)))
		}
		_ = w.Flush()
		if !show {
			fmt.Println("\n(full token/key: rdbg token ls --show; one-liners: rdbg token one <label>)")
		}
		return 0
	case "one":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: rdbg token one <label|token>")
			return 2
		}
		ti, err := findToken(st, args[1])
		if err != nil {
			fmt.Fprintf(os.Stderr, "rdbg token one: %v\n", err)
			return 1
		}
		fmt.Print(tokenBanner(st, ti))
		return 0
	case "rm", "revoke":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: rdbg token rm <label|token>")
			return 2
		}
		res, err := apiTokenRevoke(st, args[1])
		if err != nil {
			fmt.Fprintf(os.Stderr, "rdbg token rm: %v\n", err)
			return 1
		}
		fmt.Printf("revoked target %q (%v session(s) closed)\n", res["label"], res["sessions_closed"])
		return 0
	default:
		fmt.Fprintf(os.Stderr, "rdbg token: unknown subcommand %q\n", sub)
		return 2
	}
}

func shortDur(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	return fmt.Sprintf("%dh%dm", int(d.Hours()), int(d.Minutes())%60)
}

func cmdInfo(args []string) int {
	fs := flag.NewFlagSet("info", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print raw JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: rdbg info [-json] <session>")
		return 2
	}
	st, err := controllerState()
	if err != nil {
		fmt.Fprintf(os.Stderr, "rdbg: %v\n", err)
		return 1
	}
	conn, err := dialControl(st, fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "rdbg: %v\n", err)
		return 1
	}
	defer conn.Close()
	id := randomHex(6)
	b, _ := json.Marshal(Msg{Type: "sysinfo", ID: id})
	if err := conn.WriteMessage(websocket.TextMessage, b); err != nil {
		fmt.Fprintf(os.Stderr, "rdbg: %v\n", err)
		return 1
	}
	for {
		_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		_, data, err := conn.ReadMessage()
		if err != nil {
			fmt.Fprintf(os.Stderr, "rdbg: %v\n", err)
			return 1
		}
		var m Msg
		if json.Unmarshal(data, &m) != nil {
			continue
		}
		if m.Type == "session_closed" {
			fmt.Fprintln(os.Stderr, "rdbg: session closed")
			return 1
		}
		if m.ID != id || m.Type != "sysinfo" || m.Info == nil {
			continue
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(m.Info)
			return 0
		}
		i := m.Info
		fmt.Printf("platform : %s/%s\nhost     : %s\nuser     : %s\n", i.OS, i.Arch, i.Hostname, i.User)
		if i.Kernel != "" {
			fmt.Printf("kernel   : %s\n", i.Kernel)
		}
		if i.Shell != "" {
			fmt.Printf("shell    : %s\n", i.Shell)
		}
		fmt.Printf("home     : %s\nroot     : %v\npid      : %d\nexe      : %s\n", i.Home, i.Root, i.PID, i.Exe)
		return 0
	}
}

func cmdExec(args []string) int {
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	shell := fs.String("s", "", "shell: sh, bash, zsh, cmd, powershell, pwsh")
	cwd := fs.String("cwd", "", "working directory on the target")
	timeout := fs.Duration("timeout", 120*time.Second, "command timeout")
	stdinText := fs.String("stdin", "", "text piped to the command's stdin")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	if len(rest) < 2 {
		fmt.Fprintln(os.Stderr, "usage: rdbg exec [flags] <session> <command...>")
		return 2
	}
	sid := rest[0]
	words := rest[1:]
	if words[0] == "--" {
		words = words[1:]
	}
	cmdStr := strings.Join(words, " ")
	if cmdStr == "" {
		fmt.Fprintln(os.Stderr, "rdbg exec: empty command")
		return 2
	}
	st, err := controllerState()
	if err != nil {
		fmt.Fprintf(os.Stderr, "rdbg: %v\n", err)
		return 1
	}
	conn, err := dialControl(st, sid)
	if err != nil {
		fmt.Fprintf(os.Stderr, "rdbg: %v\n", err)
		return 1
	}
	defer conn.Close()
	id := randomHex(6)
	m := Msg{Type: "exec", ID: id, Cmd: cmdStr, Shell: *shell, Cwd: *cwd, TimeoutMS: int(timeout.Milliseconds())}
	if *stdinText != "" {
		m.Stdin = b64encStr(*stdinText)
	}
	b, _ := json.Marshal(m)
	if err := conn.WriteMessage(websocket.TextMessage, b); err != nil {
		fmt.Fprintf(os.Stderr, "rdbg: %v\n", err)
		return 1
	}
	wait := *timeout + 60*time.Second
	for {
		_ = conn.SetReadDeadline(time.Now().Add(wait))
		_, data, err := conn.ReadMessage()
		if err != nil {
			fmt.Fprintf(os.Stderr, "rdbg: lost connection to session: %v\n", err)
			return 1
		}
		var r Msg
		if json.Unmarshal(data, &r) != nil {
			continue
		}
		if r.Type == "session_closed" {
			fmt.Fprintln(os.Stderr, "rdbg: session closed")
			return 1
		}
		if r.ID != id {
			continue
		}
		switch r.Type {
		case "stdout":
			if d, err := b64dec(r.Data); err == nil {
				_, _ = os.Stdout.Write(d)
			}
		case "stderr":
			if d, err := b64dec(r.Data); err == nil {
				_, _ = os.Stderr.Write(d)
			}
		case "exit":
			if r.Error != "" {
				fmt.Fprintf(os.Stderr, "rdbg: %s\n", r.Error)
				if strings.Contains(r.Error, "timeout") {
					return 124
				}
			}
			if r.Code < 0 {
				return 1
			}
			if r.Code > 255 {
				return 255
			}
			return r.Code
		}
	}
}

func cmdGet(args []string) int {
	fs := flag.NewFlagSet("get", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	if len(rest) < 2 {
		fmt.Fprintln(os.Stderr, "usage: rdbg get <session> <remote-path> [local-path]")
		return 2
	}
	sid, remote := rest[0], rest[1]
	local := filepath.Base(remote)
	if len(rest) >= 3 {
		local = rest[2]
	}
	if fi, err := os.Stat(local); err == nil && fi.IsDir() {
		local = filepath.Join(local, filepath.Base(remote))
	}
	st, err := controllerState()
	if err != nil {
		fmt.Fprintf(os.Stderr, "rdbg: %v\n", err)
		return 1
	}
	conn, err := dialControl(st, sid)
	if err != nil {
		fmt.Fprintf(os.Stderr, "rdbg: %v\n", err)
		return 1
	}
	defer conn.Close()
	id := randomHex(6)
	b, _ := json.Marshal(Msg{Type: "get", ID: id, Path: remote})
	if err := conn.WriteMessage(websocket.TextMessage, b); err != nil {
		fmt.Fprintf(os.Stderr, "rdbg: %v\n", err)
		return 1
	}
	part := local + ".part"
	if dir := filepath.Dir(local); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "rdbg get: %v\n", err)
			return 1
		}
	}
	var f *os.File
	fail := func(emsg string) int {
		if f != nil {
			f.Close()
		}
		_ = os.Remove(part)
		fmt.Fprintf(os.Stderr, "rdbg get: %s\n", emsg)
		return 1
	}
	for {
		_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))
		_, data, err := conn.ReadMessage()
		if err != nil {
			return fail(err.Error())
		}
		var m Msg
		if json.Unmarshal(data, &m) != nil {
			continue
		}
		if m.Type == "session_closed" {
			return fail("session closed")
		}
		if m.ID != id {
			continue
		}
		switch m.Type {
		case "file_data":
			if f == nil {
				f, err = os.OpenFile(part, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
				if err != nil {
					return fail(err.Error())
				}
			}
			d, derr := b64dec(m.Data)
			if derr != nil {
				return fail(derr.Error())
			}
			if _, werr := f.Write(d); werr != nil {
				return fail(werr.Error())
			}
		case "file_end":
			if m.OK == nil || !*m.OK {
				return fail(m.Error)
			}
			if f != nil {
				if cerr := f.Close(); cerr != nil {
					return fail(cerr.Error())
				}
				f = nil
			} else if err := os.WriteFile(part, nil, 0o644); err != nil {
				return fail(err.Error())
			}
			if err := os.Rename(part, local); err != nil {
				return fail(err.Error())
			}
			fmt.Fprintf(os.Stderr, "rdbg: saved %s (%d bytes)\n", local, m.Size)
			return 0
		}
	}
}

func cmdPut(args []string) int {
	fs := flag.NewFlagSet("put", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	if len(rest) < 3 {
		fmt.Fprintln(os.Stderr, "usage: rdbg put <session> <local-path> <remote-path>")
		return 2
	}
	sid, local, remote := rest[0], rest[1], rest[2]
	fi, err := os.Stat(local)
	if err != nil {
		fmt.Fprintf(os.Stderr, "rdbg put: %v\n", err)
		return 1
	}
	if !fi.Mode().IsRegular() {
		fmt.Fprintf(os.Stderr, "rdbg put: %s is not a regular file\n", local)
		return 1
	}
	st, err := controllerState()
	if err != nil {
		fmt.Fprintf(os.Stderr, "rdbg: %v\n", err)
		return 1
	}
	conn, err := dialControl(st, sid)
	if err != nil {
		fmt.Fprintf(os.Stderr, "rdbg: %v\n", err)
		return 1
	}
	defer conn.Close()
	id := randomHex(6)
	write := func(m Msg) error {
		b, _ := json.Marshal(m)
		return conn.WriteMessage(websocket.TextMessage, b)
	}
	if err := write(Msg{Type: "put", ID: id, Path: remote, Size: fi.Size()}); err != nil {
		fmt.Fprintf(os.Stderr, "rdbg: %v\n", err)
		return 1
	}
	// wait for ack
	ackOK := false
	emsg := ""
	for !ackOK {
		_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		_, data, err := conn.ReadMessage()
		if err != nil {
			fmt.Fprintf(os.Stderr, "rdbg: %v\n", err)
			return 1
		}
		var m Msg
		if json.Unmarshal(data, &m) != nil || m.ID != id {
			continue
		}
		if m.Type == "put_ack" {
			if m.OK != nil && *m.OK {
				ackOK = true
			} else {
				emsg = m.Error
				break
			}
		}
		if m.Type == "session_closed" {
			emsg = "session closed"
			break
		}
	}
	if !ackOK {
		fmt.Fprintf(os.Stderr, "rdbg put: %s\n", emsg)
		return 1
	}
	f, err := os.Open(local)
	if err != nil {
		fmt.Fprintf(os.Stderr, "rdbg put: %v\n", err)
		return 1
	}
	defer f.Close()
	buf := make([]byte, 256*1024)
	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			if err := write(Msg{Type: "put_data", ID: id, Data: b64enc(buf[:n])}); err != nil {
				fmt.Fprintf(os.Stderr, "rdbg: %v\n", err)
				return 1
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			fmt.Fprintf(os.Stderr, "rdbg put: %v\n", rerr)
			return 1
		}
	}
	if err := write(Msg{Type: "put_end", ID: id}); err != nil {
		fmt.Fprintf(os.Stderr, "rdbg: %v\n", err)
		return 1
	}
	for {
		_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		_, data, err := conn.ReadMessage()
		if err != nil {
			fmt.Fprintf(os.Stderr, "rdbg: %v\n", err)
			return 1
		}
		var m Msg
		if json.Unmarshal(data, &m) != nil || m.ID != id {
			continue
		}
		if m.Type == "put_ok" {
			if m.OK == nil || !*m.OK {
				fmt.Fprintf(os.Stderr, "rdbg put: %s\n", m.Error)
				return 1
			}
			fmt.Fprintf(os.Stderr, "rdbg: uploaded %s -> %s (%d bytes)\n", local, remote, m.Size)
			return 0
		}
		if m.Type == "session_closed" {
			fmt.Fprintln(os.Stderr, "rdbg put: session closed")
			return 1
		}
	}
}

func cmdCleanup(args []string) int {
	fs := flag.NewFlagSet("cleanup", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: rdbg cleanup <session>")
		return 2
	}
	sid := fs.Arg(0)
	st, err := controllerState()
	if err != nil {
		fmt.Fprintf(os.Stderr, "rdbg: %v\n", err)
		return 1
	}
	conn, err := dialControl(st, sid)
	if err != nil {
		fmt.Fprintf(os.Stderr, "rdbg: %v\n", err)
		return 1
	}
	id := randomHex(6)
	b, _ := json.Marshal(Msg{Type: "cleanup", ID: id})
	_ = conn.WriteMessage(websocket.TextMessage, b)
	ok := false
	for {
		_ = conn.SetReadDeadline(time.Now().Add(45 * time.Second))
		_, data, err := conn.ReadMessage()
		if err != nil {
			fmt.Fprintf(os.Stderr, "rdbg: no cleanup report: %v\n", err)
			break
		}
		var m Msg
		if json.Unmarshal(data, &m) != nil {
			continue
		}
		if m.Type == "cleanup_report" && (m.ID == id || m.ID == "") {
			ok = m.OK != nil && *m.OK
			fmt.Printf("cleanup: %v\n", ok)
			if len(m.Removed) > 0 {
				fmt.Printf("  removed: %s\n", strings.Join(m.Removed, ", "))
			}
			if len(m.Killed) > 0 {
				fmt.Printf("  killed pids: %v\n", m.Killed)
			}
			if m.Message != "" {
				fmt.Printf("  note: %s\n", m.Message)
			}
			if m.Error != "" {
				fmt.Printf("  error: %s\n", m.Error)
			}
			break
		}
		if m.Type == "session_closed" {
			fmt.Fprintln(os.Stderr, "rdbg: session closed before cleanup report")
			break
		}
	}
	conn.Close()
	// Revoke the session/token on the relay even if the agent did not report back.
	if resp, err := apiDo(st, "POST", "/api/sessions/revoke?session="+url.QueryEscape(sid), 5*time.Second); err == nil {
		resp.Body.Close()
	}
	if !ok {
		return 1
	}
	return 0
}

func cmdAttach(args []string) int {
	fs := flag.NewFlagSet("attach", flag.ContinueOnError)
	shell := fs.String("s", "", "shell to start on the target")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: rdbg attach [flags] <session>")
		return 2
	}
	sid := fs.Arg(0)
	st, err := controllerState()
	if err != nil {
		fmt.Fprintf(os.Stderr, "rdbg: %v\n", err)
		return 1
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprintln(os.Stderr, "rdbg attach: stdin is not a terminal — use `rdbg exec` for non-interactive commands")
		return 1
	}
	conn, err := dialControl(st, sid)
	if err != nil {
		fmt.Fprintf(os.Stderr, "rdbg: %v\n", err)
		return 1
	}
	defer conn.Close()

	var wmu sync.Mutex
	send := func(m Msg) {
		b, _ := json.Marshal(m)
		wmu.Lock()
		_ = conn.WriteMessage(websocket.TextMessage, b)
		wmu.Unlock()
	}
	cols, rows, gerr := term.GetSize(int(os.Stdout.Fd()))
	if gerr != nil || cols <= 0 || rows <= 0 {
		cols, rows = 120, 30
	}
	oldState, err := term.MakeRaw(int(os.Stdin.Fd()))
	if err != nil {
		fmt.Fprintf(os.Stderr, "rdbg attach: raw mode: %v\n", err)
		return 1
	}
	defer term.Restore(int(os.Stdin.Fd()), oldState)

	id := randomHex(6)
	fmt.Fprintf(os.Stderr, "\r\nrdbg: attached to %s — press Ctrl-] to detach (closes the remote shell)\r\n", sid)
	send(Msg{Type: "pty_open", ID: id, Shell: *shell, Cols: cols, Rows: rows})

	sigCh := make(chan os.Signal, 1)
	notifyResize(sigCh)
	go func() {
		for range sigCh {
			if c, r, err := term.GetSize(int(os.Stdout.Fd())); err == nil && c > 0 && r > 0 {
				send(Msg{Type: "pty_resize", ID: id, Cols: c, Rows: r})
			}
		}
	}()

	var detached int32
	go func() {
		buf := make([]byte, 4096)
		for {
			n, rerr := os.Stdin.Read(buf)
			if n > 0 {
				data := buf[:n]
				if i := bytes.IndexByte(data, 0x1d); i >= 0 { // Ctrl-]
					if i > 0 {
						send(Msg{Type: "pty_input", ID: id, Data: b64enc(data[:i])})
					}
					atomic.StoreInt32(&detached, 1)
					send(Msg{Type: "pty_close", ID: id})
					time.Sleep(80 * time.Millisecond)
					conn.Close()
					return
				}
				send(Msg{Type: "pty_input", ID: id, Data: b64enc(data)})
			}
			if rerr != nil {
				return
			}
		}
	}()

	for {
		_, data, err := conn.ReadMessage()
		if err != nil {
			if atomic.LoadInt32(&detached) == 1 {
				fmt.Fprint(os.Stderr, "\r\nrdbg: detached\r\n")
			}
			return 0
		}
		var m Msg
		if json.Unmarshal(data, &m) != nil {
			continue
		}
		if m.Type == "session_closed" {
			if atomic.LoadInt32(&detached) == 1 {
				return 0
			}
			fmt.Fprint(os.Stderr, "\r\nrdbg: session closed\r\n")
			return 1
		}
		if m.ID != id {
			continue
		}
		switch m.Type {
		case "pty_data":
			if d, derr := b64dec(m.Data); derr == nil {
				_, _ = os.Stdout.Write(d)
			}
		case "pty_exit":
			if atomic.LoadInt32(&detached) == 1 {
				fmt.Fprint(os.Stderr, "\r\nrdbg: detached\r\n")
				return 0
			}
			fmt.Fprintf(os.Stderr, "\r\nrdbg: shell exited (%d)\r\n", m.Code)
			if m.Code == 0 {
				return 0
			}
			return 1
		}
	}
}
