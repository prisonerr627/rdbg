package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
)

// cmdMCP runs a Model Context Protocol server over stdio (newline-delimited
// JSON-RPC 2.0). Each tool call shells out to this same rdbg binary, so the
// harness only needs the path to rdbg.
func cmdMCP(args []string) int {
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "rdbg mcp:", err)
		return 1
	}
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 0, 1<<20), 32<<20)
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	write := func(v any) {
		b, _ := json.Marshal(v)
		_, _ = out.Write(b)
		_ = out.WriteByte('\n')
		_ = out.Flush()
	}
	for in.Scan() {
		line := strings.TrimSpace(in.Text())
		if line == "" {
			continue
		}
		var req struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			write(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32700, "message": "parse error"}})
			continue
		}
		hasID := len(req.ID) > 0 && string(req.ID) != "null"
		switch req.Method {
		case "initialize":
			ver := "2024-11-05"
			var p struct {
				ProtocolVersion string `json:"protocolVersion"`
			}
			if json.Unmarshal(req.Params, &p) == nil && p.ProtocolVersion != "" {
				ver = p.ProtocolVersion
			}
			write(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{
				"protocolVersion": ver,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "rdbg", "version": version},
			}})
		case "notifications/initialized", "notifications/cancelled":
			// notifications never get a response
		case "ping":
			if hasID {
				write(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{}})
			}
		case "tools/list":
			write(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"tools": mcpTools()}})
		case "tools/call":
			var p struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			}
			if err := json.Unmarshal(req.Params, &p); err != nil {
				write(map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32602, "message": "invalid params"}})
				continue
			}
			text, isErr := mcpCall(exe, p.Name, p.Arguments)
			write(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{
				"content": []map[string]any{{"type": "text", "text": text}},
				"isError": isErr,
			}})
		default:
			if hasID {
				write(map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32601, "message": "method not found: " + req.Method}})
			}
		}
	}
	return 0
}

func mcpTools() []map[string]any {
	obj := func(props map[string]any, required ...string) map[string]any {
		m := map[string]any{"type": "object", "properties": props}
		if len(required) > 0 {
			m["required"] = required
		}
		return m
	}
	str := func(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
	num := func(desc string) map[string]any { return map[string]any{"type": "number", "description": desc} }
	return []map[string]any{
		{
			"name":        "rdbg_ls",
			"description": "List machines currently connected to the rdbg relay (session id, target label, platform, host, user, pid, exe).",
			"inputSchema": obj(map[string]any{}),
		},
		{
			"name":        "rdbg_info",
			"description": "System information for a connected machine (os, arch, host, user, kernel, shell, home, root, pid, exe).",
			"inputSchema": obj(map[string]any{"session": str("session id from rdbg_ls")}, "session"),
		},
		{
			"name":        "rdbg_exec",
			"description": "Run a command on the remote machine. Returns combined stdout+stderr and the remote exit code. Default shell: bash on Unix, PowerShell on Windows (pass shell=\"cmd\" or \"pwsh\" to change).",
			"inputSchema": obj(map[string]any{
				"session":   str("session id from rdbg_ls"),
				"command":   str("command line to run on the target"),
				"shell":     str("optional: sh, bash, zsh, cmd, powershell, pwsh"),
				"cwd":       str("optional working directory on the target"),
				"timeout_s": num("optional timeout in seconds (default 120; exit code 124 on timeout)"),
				"stdin":     str("optional text piped to the command's stdin"),
			}, "session", "command"),
		},
		{
			"name":        "rdbg_get",
			"description": "Download a file from the remote machine to the controller host.",
			"inputSchema": obj(map[string]any{
				"session":     str("session id from rdbg_ls"),
				"remote_path": str("path on the target"),
				"local_path":  str("optional local destination (default: basename in cwd)"),
			}, "session", "remote_path"),
		},
		{
			"name":        "rdbg_put",
			"description": "Upload a local file from the controller host to the remote machine.",
			"inputSchema": obj(map[string]any{
				"session":     str("session id from rdbg_ls"),
				"local_path":  str("path on the controller host"),
				"remote_path": str("destination path on the target"),
			}, "session", "local_path", "remote_path"),
		},
		{
			"name":        "rdbg_cleanup",
			"description": "Finish a debug session: kills the agent's child processes, deletes the agent binary, and revokes that target's key. Shell history and the temp dir are left untouched. Call this when done debugging a session.",
			"inputSchema": obj(map[string]any{"session": str("session id from rdbg_ls")}, "session"),
		},
		{
			"name":        "rdbg_token_add",
			"description": "Create a new per-target key for another machine and return its bootstrap one-liners (Linux/macOS curl, Windows PowerShell, and OpenWrt/busybox wget — routers usually have no curl). Pass platform=\"openwrt\" to get only the OpenWrt one-liner.",
			"inputSchema": obj(map[string]any{
				"label":    str("optional unique target name (e.g. win-pc)"),
				"platform": str("optional: \"openwrt\" returns only the wget-based OpenWrt one-liner"),
			}),
		},
		{
			"name":        "rdbg_up",
			"description": "Start the rdbg relay (idempotent if already running) and print bootstrap one-liners for the 'default' target (Linux/macOS curl, Windows PowerShell, OpenWrt busybox wget).",
			"inputSchema": obj(map[string]any{
				"hostname": str("public hostname of an existing cloudflared named tunnel (e.g. debug.example.com)"),
				"bind":     str("extra bind address for the relay, e.g. tailnet IP 100.x.y.z when the tunnel targets it"),
			}),
		},
	}
}

func mcpArg(a map[string]any, k string) string {
	v, ok := a[k]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func mcpArgNum(a map[string]any, k string) (int, bool) {
	v, ok := a[k]
	if !ok || v == nil {
		return 0, false
	}
	switch n := v.(type) {
	case float64:
		return int(n), true
	case int:
		return n, true
	case string:
		var i int
		if _, err := fmt.Sscanf(n, "%d", &i); err == nil {
			return i, true
		}
	}
	return 0, false
}

func mcpCall(exe, name string, a map[string]any) (string, bool) {
	if a == nil {
		a = map[string]any{}
	}
	switch name {
	case "rdbg_ls":
		text, code := runRdbg(exe, "ls", "-json")
		return finishText(text, code)
	case "rdbg_info":
		return finishText(runRdbg(exe, "info", "-json", mcpArg(a, "session")))
	case "rdbg_exec":
		argv := []string{"exec"}
		if s := mcpArg(a, "shell"); s != "" {
			argv = append(argv, "-s", s)
		}
		if c := mcpArg(a, "cwd"); c != "" {
			argv = append(argv, "--cwd", c)
		}
		if t, ok := mcpArgNum(a, "timeout_s"); ok && t > 0 {
			argv = append(argv, "--timeout", fmt.Sprintf("%ds", t))
		}
		if s := mcpArg(a, "stdin"); s != "" {
			argv = append(argv, "--stdin", s)
		}
		argv = append(argv, mcpArg(a, "session"), mcpArg(a, "command"))
		text, code := runRdbg(exe, argv...)
		if text != "" && !strings.HasSuffix(text, "\n") {
			text += "\n"
		}
		text += fmt.Sprintf("[exit code: %d]", code)
		return text, false
	case "rdbg_get":
		argv := []string{"get", mcpArg(a, "session"), mcpArg(a, "remote_path")}
		if l := mcpArg(a, "local_path"); l != "" {
			argv = append(argv, l)
		}
		return finishText(runRdbg(exe, argv...))
	case "rdbg_put":
		return finishText(runRdbg(exe, "put", mcpArg(a, "session"), mcpArg(a, "local_path"), mcpArg(a, "remote_path")))
	case "rdbg_cleanup":
		return finishText(runRdbg(exe, "cleanup", mcpArg(a, "session")))
	case "rdbg_token_add":
		argv := []string{"token", "add"}
		if l := mcpArg(a, "label"); l != "" {
			argv = append(argv, l)
		}
		text, code := runRdbg(exe, argv...)
		if code == 0 {
			if mcpArg(a, "platform") == "openwrt" {
				if line := openwrtLiner(text); line != "" {
					text = line
				}
			} else {
				text = withOpenWRT(text)
			}
		}
		return finishText(text, code)
	case "rdbg_up":
		argv := []string{"up"}
		if h := mcpArg(a, "hostname"); h != "" {
			argv = append(argv, "--hostname", h)
		}
		if b := mcpArg(a, "bind"); b != "" {
			argv = append(argv, "--bind", b)
		}
		text, code := runRdbg(exe, argv...)
		return finishText(withOpenWRT(text), code)
	}
	return "unknown tool: " + name, true
}

var curlLinerRE = regexp.MustCompile(`curl -fsSL (https?://[^\s|]+)/s\|sh -s -- (\S+)`)

// openwrtLiner turns the Linux curl one-liner from a banner/token output into the
// OpenWrt/busybox form (routers ship wget/uclient-fetch, rarely curl).
func openwrtLiner(text string) string {
	m := curlLinerRE.FindStringSubmatch(text)
	if m == nil {
		return ""
	}
	url, key := m[1]+"/s", m[2]
	return fmt.Sprintf("wget -O /tmp/rdbg-boot.sh %s && sh /tmp/rdbg-boot.sh %s\n(no wget? /bin/busybox wget -O /tmp/rdbg-boot.sh %s && sh /tmp/rdbg-boot.sh %s)", url, key, url, key)
}

// withOpenWRT appends the OpenWrt one-liner block to a banner/token output.
func withOpenWRT(text string) string {
	if strings.Contains(text, "OpenWrt") {
		return text
	}
	if line := openwrtLiner(text); line != "" {
		text += "\n\nOpenWrt (no curl; busybox wget):\n  " + line
	}
	return text
}

func finishText(text string, code int) (string, bool) {
	if text == "" {
		text = fmt.Sprintf("(no output, exit code %d)", code)
	}
	return text, code != 0
}

func runRdbg(exe string, argv ...string) (string, int) {
	cmd := exec.Command(exe, argv...)
	var out, errb strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &errb
	err := cmd.Run()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			return "failed to run rdbg: " + err.Error(), 1
		}
	}
	text := strings.TrimRight(out.String(), "\n")
	if errb.Len() > 0 {
		if text != "" {
			text += "\n"
		}
		text += strings.TrimRight(errb.String(), "\n")
	}
	return text, code
}
