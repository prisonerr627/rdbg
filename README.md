# rdbg

**Remote debugging for AI agents and humans.** `rdbg` gives you a shell, file transfer and
system info on a remote machine, without opening any inbound port on it. The target
dials *out* to a relay you control, and all traffic is end-to-end encrypted.

- Works on Linux, macOS and Windows targets (amd64 and arm64).
- One pasted line on the target starts a session. One command removes every trace.
- Ships an **MCP server** (`rdbg mcp`), so Claude Code, Codex and other AI harnesses can use it as native tools.

> Use only on machines you own or are explicitly authorized to debug. The one-liner is
> remote code execution by design.

## Contents

- [Install](#install)
- [Quick start](#quick-start)
- [Use from AI harnesses](#use-from-ai-harnesses-claude-code-codex-)
- [How it works](#how-it-works)
- [Command reference](#command-reference)
- [Cleanup](#cleanup)
- [Security model](#security-model)
- [Platform notes](#platform-notes)
- [Container mode](#container-mode-hosted-relay)
- [Source layout](#source-layout) · [Limitations](#limitations--ideas)

## Install

Requires Docker (the Go toolchain runs in a container, so nothing is installed on the host).

```bash
git clone https://github.com/prisonerr627/rdbg.git && cd rdbg

# build: produces ./rdbg (embeds all 6 agent binaries) and dist/rdbg-<os>-<arch>
docker run --rm -v "$PWD":/src -w /src -v rdbg-gomod:/go/pkg/mod golang:1.23 bash ./build.sh

# put it on your PATH
install -m 755 rdbg ~/.local/bin/rdbg
rdbg help
```

You also need [`cloudflared`](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/)
on the controller machine for the default quick tunnel.

## Quick start

```bash
# 1) start the relay and a tunnel; this prints one-liners
rdbg up

#   tunnel : https://<random>.trycloudflare.com
#   admin  : http://127.0.0.1:8787 (local only)
#   Linux/macOS:        curl -fsSL https://<tunnel>/s|sh -s -- <key>
#   Windows PowerShell: $k='<key>';iex(irm https://<tunnel>/p)

# 2) paste the matching one-liner on the target machine, then:
rdbg ls                                              # list connected sessions
rdbg info   <session>
rdbg exec   <session> "systemctl status nginx --no-pager"
rdbg exec   --timeout 30s -s bash <session> "tail -n 200 /var/log/syslog"
rdbg attach <session>                                # interactive shell; Ctrl-] detaches
rdbg get    <session> /var/log/syslog ./syslog       # download
rdbg put    <session> ./fix.sh /tmp/fix.sh           # upload

# 3) more machines: give each its own key so you can revoke them separately
rdbg token add win-pc        # prints one-liners for that target
rdbg token ls
rdbg token rm win-pc

# 4) finish: remove the agent from the target, then stop the relay
rdbg cleanup <session>
rdbg down
```

## Use from AI harnesses (Claude Code, Codex, ...)

`rdbg mcp` runs a Model Context Protocol stdio server. The harness gets these tools instead
of raw shell commands: `rdbg_up`, `rdbg_ls`, `rdbg_info`, `rdbg_exec`, `rdbg_get`,
`rdbg_put`, `rdbg_cleanup`, `rdbg_token_add`.

Make sure `rdbg` is on your `PATH` (see [Install](#install)), then register it once:

```bash
claude mcp add --scope user rdbg -- rdbg mcp     # Claude Code
codex  mcp add rdbg -- rdbg mcp                  # Codex
```

Or add it to a project's `.mcp.json` (Claude Code):

```json
{
  "mcpServers": {
    "rdbg": { "command": "rdbg", "args": ["mcp"] }
  }
}
```

**Without MCP:** allow `Bash(rdbg:*)` in your Claude Code permissions and add this to `CLAUDE.md`:

```markdown
## Remote debugging (rdbg)
- Start or reuse the relay: `rdbg up` (prints the one-liner to paste on the target).
  For a named tunnel: `rdbg up --hostname debug.example.com`.
- `rdbg ls` lists sessions. Then `rdbg info <id>`, `rdbg exec <id> "command"`,
  `rdbg get|put <id> ...`. `rdbg attach <id>` is interactive and needs a TTY.
- When done: `rdbg cleanup <id>` (kills the agent's children, deletes the agent binary, revokes its key), then `rdbg down`.
- Only paste the one-liner on machines the user owns.
```

Every MCP tool calls the same `rdbg` binary. State lives in `~/.rdbg/state.json`, and the
controller is the machine that runs the harness.

## How it works

```mermaid
flowchart LR
    subgraph YOU["Your machine (AI agent / you)"]
        CLI["Controller CLI<br/>rdbg exec / attach / get / put"]
        RELAY["Relay<br/>127.0.0.1:8787"]
        CF["cloudflared tunnel"]
        CLI -->|"local admin key"| RELAY
        RELAY --- CF
    end

    EDGE(("Cloudflare edge<br/>sees only encrypted frames"))

    subgraph TARGET["Target machine (Linux / macOS / Windows)"]
        AGENT["rdbg agent<br/>runs as current user"]
    end

    CF <-->|"HTTPS / WSS"| EDGE
    AGENT -->|"outbound only, no open port<br/>AES-256-GCM frames"| EDGE
```

1. **Start:** `rdbg up` runs the relay on `127.0.0.1` and opens a Cloudflare tunnel to it
   (a quick tunnel, or a named tunnel you already have).
2. **Connect:** you paste the one-liner on the target. It downloads the agent from the
   tunnel and the agent dials *out*, so the target needs no inbound port.
3. **Control:** the controller CLI (or an AI agent) talks to the relay on `127.0.0.1`.
   The relay forwards commands to the agent and streams the output back.
4. **Encrypt:** relay and agent traffic is encrypted end to end with a per-target key.
   The key is only in the one-liner, so Cloudflare cannot read it.
5. **Clean up:** `rdbg cleanup <session>` removes the agent and revokes its key.

Components:

- **Relay** (`/ws/client`, `/ws/control`, `/api/*`, `/s`, `/p`, `/bin/...`): keeps the target
  registry (id + key + label), authenticates agents, decrypts their frames and bridges them
  to the controller. It serves the public bootstrap scripts (`/s` shell, `/p` PowerShell,
  no secrets) and embeds the 9 agent binaries at `/bin/<os>/<arch>` (linux/darwin/windows
  amd64+arm64, plus linux arm, mips, mipsle for routers/OpenWrt).
- **Agent** (`rdbg connect`): runs commands with `sh -c` on Unix (bash/zsh/sh selectable)
  or PowerShell on Windows (`cmd`, `pwsh` selectable). It streams stdout/stderr, returns
  exit codes and kills the process group on timeout. PTY sessions use `creack/pty` on Unix
  and ConPTY on Windows. It reconnects for up to 3 minutes after a drop.
- **Wire protocol:** one JSON envelope (`Msg`), plaintext on the local controller link and
  encrypted on the agent link. Binary payloads are base64 inside it. A WebSocket ping every
  20 s keeps the tunnel alive.

## Command reference

| Command | Notes |
|---|---|
| `rdbg up [--port 8787] [--hostname H] [--bind ADDR] [--foreground]` | Start the relay and a tunnel. Quick tunnel by default. `--hostname` uses an existing named tunnel whose public hostname forwards to this relay on port 8787. If that tunnel points at a tailnet or LAN address, add `--bind <that address>` so the relay listens there too (127.0.0.1 stays up). Runs detached. Logs: `~/.rdbg/relay.log`. State: `~/.rdbg/state.json`. Re-running prints the banner for a live target. |
| `rdbg token add [label]` | Create a new target (new key and id) and print its one-liners. Labels are unique. |
| `rdbg token ls [-show]` | List targets: label, id, key (masked unless `-show`), sessions, age. |
| `rdbg token one <label\|token>` | Reprint a target's one-liners. |
| `rdbg token rm <label\|token>` | Revoke one target and close its sessions. Others are unaffected. |
| `rdbg ls [-json]` | List sessions (`SESSION TARGET PLATFORM HOST USER PID CONNECTED EXE`). |
| `rdbg info [-json] <session>` | OS/arch, host, user, kernel, shell, home, root, pid, exe. |
| `rdbg exec [-s shell] [--cwd dir] [--timeout 120s] [--stdin text] <session> <cmd...>` | Streams stdout and stderr, exits with the remote exit code. A timeout exits with 124. |
| `rdbg attach [-s shell] <session>` | Interactive PTY. Resize is forwarded. `Ctrl-]` detaches and closes the remote shell. |
| `rdbg get <session> <remote> [local]` | Chunked download (`.part` file until complete). |
| `rdbg put <session> <local> <remote>` | Chunked upload. Creates parent directories. |
| `rdbg cleanup <session>` | Finish the session: kill the agent's child processes and PTYs, delete the agent binary, revoke the target key. Shell history and the temp dir are left untouched. Prints a report. |
| `rdbg down [--force]` | Stop the relay and cloudflared. Refuses while sessions are connected unless `--force`. |
| `rdbg serve --key K [--psk P] [--public-url URL]` | Relay only (container mode, bring your own cloudflared). |
| `rdbg mcp` | MCP stdio server. |

## Cleanup

`rdbg cleanup <session>` finishes a session. It is deliberately limited to removing the agent
itself — it does not touch shell history or the temp dir:

1. kills every child process the agent started (process group / `taskkill /T`) and every PTY;
2. deletes the agent binary. On Unix the running binary is unlinked. On Windows a detached
   `cmd.exe` helper waits for the exit, deletes the `.exe` (with retries) and then itself;
3. replies with a report (`removed`, `killed`) and exits. The relay then revokes that target's
   id and key, so the agent is rejected (`/ws/client` 401) while other targets keep working.

**Terminal-bound lifetime:** the agent is tied to the terminal the one-liner was pasted in.
When that terminal closes (Unix: the controlling terminal's session leader — the interactive
shell — exits; Windows: the PowerShell process that ran the one-liner exits), the agent runs
the same cleanup by itself: kills its children/PTYs, deletes its binary, and notifies the
relay so the target key is revoked. Running the one-liner without a terminal (script, cron,
service, non-interactive `ssh host '…'`) does not arm this — the agent keeps running until
`rdbg cleanup`. On Windows the cmd.exe scriptblock form (transient PowerShell) does not arm it
either; use the short PowerShell form.

Left in place on purpose: the shell history (the pasted one-liner stays in history if the shell
saved it) and the temp dir `.rdbg-<key>` (it may still hold `client.log`). Delete those yourself
if you want them gone.

If the agent can't be reached, `rdbg cleanup` still revokes the session and target on the
relay. A reconnecting agent is rejected and deletes its binary.

Notes:
- `rdbg down --force` disconnects live sessions. Agents retry for 3 minutes and then delete
  their binary, so prefer `cleanup` first.
- Pasting one one-liner on two machines makes them share a key. The key is revoked only
  after the last of them is cleaned up. Use `token add` for real per-machine revocation.
- Background processes you start yourself (for example a restarted service) are not tracked
  and are left running by `cleanup`.

## Security model

- **Target key (psk):** the only per-target secret. The default is 6 characters (36 bits).
  Set `RDBG_KEY_CHARS=22` for a 128-bit key. HKDF expands either to the 256-bit AES key.
  It is delivered only by the one-liner you paste (`sh -s -- <key>`, the `$k` variable in
  PowerShell, or a scriptblock argument for cmd.exe). The relay never serves it and it is
  not in the bootstrap scripts. On the target it reaches the agent through the `RDBG_PSK`
  environment variable. Shell history is not modified by `cleanup`.
  **Trade-off:** a 6-character key is meant for tiny one-liners and short-lived sessions that
  you revoke afterwards. It is not brute-force resistant: someone who captured the encrypted
  frames could enumerate the 2^36 key space offline. Use `RDBG_KEY_CHARS=22` when the
  end-to-end guarantee must hold against a network adversary.
- **Target id** (11 chars): `base64url(HMAC-SHA256(key, "rdbg-token-v1")[:8])`. It appears in
  the agent WebSocket query (`/ws/client?token=<id>`) and in `rdbg token ls`. It is one-way
  derived from the key, so seeing it in logs or proxies does not reveal the key, and an id
  alone cannot open a session.
- **Admin key** (128-bit, new for each `rdbg up`): required for all `/api/*` and
  `/ws/control`. Stored in `~/.rdbg/state.json` (mode 0600). Admin endpoints also reject any
  request that came through cloudflared (`CF-Connecting-IP` or `X-Forwarded-For` present),
  so the control plane is unreachable from the internet even with the key.
- **Frames:** AES-256-GCM with a key from HKDF-SHA256(psk, salt = token, info =
  `rdbg-e2e-v1`) and a random 96-bit nonce per message (`nonce(12) || ciphertext`).
  Relay-to-controller traffic stays on 127.0.0.1 as plaintext JSON. Agent-to-relay traffic is
  always encrypted: plaintext or undecryptable frames are closed with code 1008, and a wrong
  key fails the handshake immediately and the agent removes itself.
- **What Cloudflare sees:** the generic bootstrap script, the agent binary and encrypted
  WebSocket frames. Without the key it can neither connect as an agent nor read or forge
  traffic.
- **Agent footprint:** it downloads only from the tunnel URL in the bootstrap script, installs
  no autostart or service, and exits on its own if the relay disappears or the token is revoked.
- On Windows, Defender may flag hidden PowerShell or ConPTY activity started this way.

## Platform notes

| | Linux | macOS | Windows |
|---|---|---|---|
| bootstrap | `curl .../s \| sh -s -- <key>` (falls back to `wget`) | same | `$k='<key>'; iex(irm .../p)`. From cmd.exe: `powershell -NoP -C "&([scriptblock]::Create((irm .../p)))'<key>'"` |
| default exec shell | `bash` if present, else `sh` (`-s sh/zsh/bash/fish/pwsh`) | same | `powershell.exe` (`-s cmd` / `-s pwsh`) |
| PTY | `creack/pty` | `creack/pty` | ConPTY (Windows 10 1809+) |
| self-delete | `unlink` while running | same | detached `cmd.exe` helper |
| terminal-bound cleanup | pty session leader (`/dev/tty` + `getsid`) | same | `--watch-pid` of the PowerShell that ran the one-liner |
| agents built | amd64, arm64 (static) | amd64, arm64 | amd64, arm64 |
| extra Linux agents (routers / OpenWrt) | arm (v7), mips, mipsle | — | — |

Windows exec wraps PowerShell so that output is UTF-8, non-terminating errors become non-zero
exits and the exit code of the last native command is propagated. ConPTY gives no EOF when the
process exits, so the agent watches the shell process and closes the pseudoconsole itself.

Tested end to end on Windows 10 x64 (build 19045, PowerShell 5.1): the scriptblock one-liner,
encrypted connect, `info`, PowerShell and `-s cmd` exec, exit codes, timeout kill, stdin,
`get`/`put`, interactive `attach`, and `cleanup`. macOS is only cross-compiled, not tested.
Set `RDBG_LOG=<path>` in the agent environment to capture agent-side logs.

## Container mode (hosted relay)

```bash
cp .env.example .env   # set RDBG_ADMIN_KEY and RDBG_PSK (e.g. openssl rand -hex 24)
docker compose up -d --build
docker compose logs cloudflared | grep trycloudflare   # public hostname

# the controller on the host talks to the published 127.0.0.1:8787 port:
export RDBG_ADMIN_KEY=... RDBG_PORT=8787
rdbg ls
rdbg token add win-pc        # extra targets work the same (the relay keeps them in memory)

# default target one-liners (key from .env):
#   curl -fsSL https://<host>/s|sh -s -- <RDBG_PSK>
#   $k='<RDBG_PSK>';iex(irm https://<host>/p)
```

Set `RDBG_PUBLIC_URL=https://<host>` in `.env` so the container logs print complete one-liners.

For a stable hostname, replace the `cloudflared` service command with your named tunnel
(`tunnel --no-autoupdate run --token <TUNNEL_TOKEN>`, with ingress pointing at
`http://rdbg:8787`). With compose, stop everything with `docker compose down` (not `rdbg down`).
Keep `.env` out of git; it is already in `.gitignore`.

## Source layout

| file | role |
|---|---|
| `main.go` | CLI dispatch and help |
| `protocol.go` | `Msg` envelope, sysinfo struct, base64 helpers |
| `crypto.go` | HKDF-SHA256, AES-256-GCM frame seal/open |
| `frame.go` | `frameConn`: encrypted and unencrypted WebSocket framing |
| `relay.go` | HTTP/WS relay, session and target registry, token API, bootstrap scripts, embedded `dist/` |
| `host.go` | `up` / `serve` / `down`, state file, cloudflared launcher, banners |
| `controller.go` | `ls` / `info` / `exec` / `attach` / `get` / `put` / `cleanup` / `token` |
| `client.go` | agent: connect/reconnect loop, exec, PTY, file transfer, cleanup |
| `mcp.go` | `rdbg mcp`: MCP stdio server |
| `pty_unix.go`, `pty_windows.go` | PTY, shell invocation and process-tree kill per OS |
| `sysinfo_{unix,windows}.go` | `info` payload |
| `remove_{unix,windows}.go`, `resize_{unix,windows}.go` | self-delete (binary only), SIGWINCH, detach/spawn |
| `build.sh`, `Dockerfile`, `docker-compose.yml` | cross-compile and container packaging |

## Limitations / ideas

- One relay per state file. Targets live in the relay's memory, so a relay restart drops
  them; run `rdbg up` again.
- `attach` needs a local terminal. From an AI agent use `exec`.
- Quick-tunnel hostnames change on every `rdbg up` and can take up to a minute to resolve;
  the agent retries automatically. Use `--hostname` with a named tunnel for a stable URL.
- Cloudflared quick tunnels are bandwidth-limited and may throttle large transfers.
- Possible next steps: a per-session command audit log, optional token expiry, and saving
  targets to disk across relay restarts.
