package main

import (
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
)

var version = "0.1.0"

func signalNotify(ch chan<- os.Signal, sigs ...os.Signal) { signal.Notify(ch, sigs...) }

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) == 0 {
		usage(os.Stderr)
		return 2
	}
	switch args[0] {
	case "up":
		return cmdUp(args[1:])
	case "serve":
		return cmdServe(args[1:])
	case "down":
		return cmdDown(args[1:])
	case "ls", "sessions":
		return cmdLs(args[1:])
	case "info":
		return cmdInfo(args[1:])
	case "exec":
		return cmdExec(args[1:])
	case "attach":
		return cmdAttach(args[1:])
	case "get":
		return cmdGet(args[1:])
	case "put":
		return cmdPut(args[1:])
	case "token", "tokens":
		return cmdToken(args[1:])
	case "cleanup":
		return cmdCleanup(args[1:])
	case "connect":
		return cmdConnect(args[1:])
	case "mcp":
		return cmdMCP(args[1:])
	case "version", "-v", "--version":
		fmt.Println("rdbg " + version)
		return 0
	case "help", "-h", "--help":
		usage(os.Stdout)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "rdbg: unknown command %q\n\n", args[0])
		usage(os.Stderr)
		return 2
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `rdbg — remote debugging agent over a cloudflared tunnel

  rdbg up [--port 8787] [--hostname debug.example.com] [--bind ADDR] [--foreground]
        Start the local relay + a cloudflared quick tunnel (or use an existing named
        tunnel hostname; --bind adds a listener on e.g. the tailnet IP that tunnel
        targets). Prints one-liners to paste on the machine you want to debug
        (Linux, macOS, Windows). Every target gets its own key.

  rdbg token add [label]
        Create another target (token + key) and print its one-liners.
  rdbg token ls [-show]
        List targets (label, token prefix, sessions, created).
  rdbg token one <label|token>
        Reprint the one-liners for a target.
  rdbg token rm <label|token>
        Revoke one target and close its sessions (other targets keep working).

  rdbg ls [-json]
        List connected machines.
  rdbg info <session>
        System information for a connected machine.
  rdbg exec [-s shell] [--cwd dir] [--timeout 120s] [--stdin text] <session> <command...>
        Run a command on the remote machine; stdout/stderr stream here and the
        remote exit code is returned.
  rdbg attach [-s shell] <session>
        Interactive PTY shell over the tunnel (Ctrl-] detaches).
  rdbg get <session> <remote-path> [local-path]
        Download a file from the remote machine.
  rdbg put <session> <local-path> <remote-path>
        Upload a file to the remote machine.
  rdbg cleanup <session>
        Finish the session: kill the agent's child processes, delete the agent
        binary, and revoke that target's key. Shell history and the temp dir
        are left untouched.
  rdbg down [--force]
        Stop the relay and tunnel (refuses while sessions are connected).
  rdbg serve [--port 8787] [--bind 0.0.0.0] [--key K] [--psk P] [--public-url URL]
        Run only the relay (container mode; bring your own cloudflared).
  rdbg connect --server URL --psk P
        Agent mode (what the one-liner runs on the target).
  rdbg mcp
        Model Context Protocol server over stdio (Claude Code, Codex, other
        agent harnesses): exposes rdbg_ls, rdbg_info, rdbg_exec, rdbg_get,
        rdbg_put, rdbg_cleanup, rdbg_token_add, rdbg_up as MCP tools.
  rdbg version

Use only on machines you own or are explicitly authorized to debug.
`)
}

func envInt(name string, def int) int {
	if v := os.Getenv(name); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}
