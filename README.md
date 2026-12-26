# `ai0` — Summon Any AI Agent to Any Machine in One Command

[![License: MIT](https://img.shields.io/badge/License-MIT-emerald.svg)](LICENSE)
[![Platforms](https://img.shields.io/badge/Platforms-Linux%20%7C%20macOS%20%7C%20Windows-blue.svg)](#quick-start)
[![Dependencies](https://img.shields.io/badge/Dependencies-Zero%20Binaries-brightgreen.svg)](#features)
[![Encryption](https://img.shields.io/badge/E2EE-AES--256--CBC%20%2B%20HMAC--SHA256-purple.svg)](#security-model--faq)

**Zero accounts. Zero servers to deploy. Zero compiled binaries. End-to-end encrypted remote shell & binary file bridge for any AI agent.**

`ai0` connects **any AI coding agent** (Antigravity, Claude Code, Codex, OpenCode, Cursor, etc.) to a target **Linux, macOS, or Windows** machine over an HTTPS rendezvous relay (default: public [`ppng.io`](https://github.com/nwtgck/piping-server), or your own 1-command self-hosted Piping Server).

<p align="center">
  <img src="assets/demo.gif" alt="ai0 split-screen demo: AI agent connecting to a remote PC over E2EE HTTPS" width="920" />
</p>

```text
 [Any AI Agent]              [HTTPS Rendezvous Relay]               [Target PC]
  skills/ai0/SKILL.md   <──  https://ppng.io/<opaque-ch>   ──>   ai0.sh / ai0.ps1
  (sh + curl + openssl)      E2EE AES-256-CBC + HMAC-SHA256      (sh+curl / PowerShell)
```

---

## Quick Start

### 1. Install (or update) the `ai0` skill

Give this prompt to your AI coding agent (Antigravity, Claude Code, Codex, OpenCode, Cursor, etc.):

**Install**:
```text
Install the ai0 skill from https://github.com/erayarslan/ai0 (folder `skills/ai0`) into your skills directory so you can use it to connect to remote computers.
```

**Update to latest**:
```text
Update your installed ai0 skill to the latest version from https://github.com/erayarslan/ai0 (folder `skills/ai0`).
```

**CLI / manual alternative**:
```sh
npx skills add erayarslan/ai0
# or copy skills/ai0/ into .agents/skills/ai0/, ~/.gemini/config/skills/ai0/, or ~/.claude/skills/ai0/
```

### 2. Start a session (give this prompt to your AI agent)

```text
Start an ai0 session so I can connect you to my other computer.
```

Your agent generates a fresh 128-bit `SID` and 256-bit `KEY`, replies with ready-to-copy **Linux / macOS** and **Windows (PowerShell)** one-liners, and waits for the encrypted handshake.

### 3. Run the one-liner on the target PC

Paste the command your agent gave you on the target computer:

**Linux / macOS**:
```sh
sh -c "$(curl -fsSL https://raw.githubusercontent.com/erayarslan/ai0/main/ai0.sh)" _ <SID> <KEY>
```
*(Runs detached in the background with auto-approve by default so you can close the terminal; pass `--fg` for foreground or `--prompt` for interactive `[y/N/a/q]` approval.)*

**Windows 10/11 PowerShell**:
```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/erayarslan/ai0/main/ai0.ps1))) <SID> <KEY>
```
*(Runs detached in the background with auto-approve by default so you can close PowerShell; pass `-Fg` for foreground or `-Prompt` for interactive `[y/N/a/q]` approval.)*

*(Credentials `<SID>` and `<KEY>` are passed locally after the download command, never inside GitHub URLs. You can also pass them via `AI0_SID` and `AI0_KEY` env vars.)*

### 4. Ask your agent to work — or kill the session

Once connected, talk to your agent normally:
- *"Check disk usage and active Docker containers on the target PC."*
- *"Pull `/var/log/app.log` to my local workspace and inspect the errors."*
- *"Push `./fix.sh` to `/tmp/fix.sh` and run it."*

**Close / kill the session (give this prompt to your AI agent)**:
```text
Close and kill the ai0 session.
```

*(You can also kill it instantly from the target PC at any time: `kill <PID>` or `kill $(cat /tmp/ai0-*.pid)` on Linux/macOS, `Stop-Process -Id <PID>` on Windows, or simply reboot — `ai0` never installs a persistent daemon.)*

---

## Why `ai0`?

| Capability | `ai0` | SSH | Tailscale / WireGuard | tmate / ngrok |
| :--- | :---: | :---: | :---: | :---: |
| **Zero accounts / signup** | Yes | Yes | No | Mostly no |
| **Zero binaries / installs on target** | Yes (`curl` / PowerShell) | Needs `sshd` | Needs client install | Needs binary |
| **Works behind NAT / CGNAT / firewalls** | Yes (outbound HTTPS) | No (needs port / jump) | Yes | Yes |
| **Built-in Windows 10/11 support** | Yes (stock PowerShell) | Optional feature | Needs install | Limited |
| **End-to-end encrypted** | Yes (`AES-256 + HMAC`) | Yes | Yes | Varies |
| **Ephemeral (no daemon / reboot persistence)** | Yes | Daemon | Daemon | Ephemeral |
| **AI agent skill ready (`SKILL.md`)** | Yes | Manual | Manual | Manual |

---

## Features

- **Zero accounts / zero binaries**: Pure POSIX `sh` + `curl` + `openssl` on Linux & macOS; pure built-in `.NET` PowerShell on Windows 10/11.
- **Full output coverage**:
  - **Live chunked streaming** (`TYPE=CHUNK` → `TYPE=END`): streams `stdout` + `stderr` in real time every ~1 s (or 32 KiB) while long commands run, with zero extra round-trips for fast commands (1 single packet).
  - **Target-enforced timeouts & full process-tree cleanup**: hung or infinite commands (`tail -f`, `ping`) kill the entire child tree (`setsid` + recursive `pgrep` on Unix, `taskkill /T /F` on Windows), returning all partial output + `EXIT=124` + `TIMED_OUT=1`.
  - **Resilient sequencing**: agent persists `AI0_SEQ + 1` immediately upon command delivery so aborted waits never desync the session; failed mid-stream chunk sends never drop buffered bytes.
  - **Large outputs & edge cases**: temp-file streaming avoids `ARG_MAX`, preserves trailing `#` comments, handles outputs without trailing newlines, and persists `CWD` across turns.
- **Binary-safe E2EE `push` / `pull` file transfer**: upload or download arbitrary binary files directly over encrypted rendezvous channels with end-to-end SHA-256 integrity checks.
- **End-to-End Authenticated Encryption (Encrypt-then-MAC)**:
  - Domain-separated keys: `ENC_KEY = SHA256("ai0-enc:" + KEY)`, `MAC_KEY = SHA256("ai0-mac:" + KEY)`.
  - Fresh 128-bit CSPRNG IV per frame, `AES-256-CBC` ciphertext, authenticated with `HMAC-SHA256` over `v1:<direction>:<seq>:<iv>:<ct_b64>`.
  - Byte-identical across Linux OpenSSL, macOS LibreSSL, and Windows PowerShell `.NET`.
  - Opaque 24-hex per-frame channel paths (`SHA256("ai0-ch:" + SID + ":" + dir + ":" + seq)[0:24]`).
- **Ephemeral Background + Auto-Approve Default**: Target runner detaches immediately with auto-approve enabled, survives closing the terminal (`SIGHUP`-immune on Linux/macOS, hidden detached CIM `Win32_Process` on Windows), prints its PID, log path, and stop command, and **never persists across reboots**.

---

## Security Model & FAQ

- **Can `ppng.io` (or a relay operator) read or modify my commands/output?**
  No. Every frame is encrypted with `AES-256-CBC` (fresh 128-bit CSPRNG IV) and authenticated with `HMAC-SHA256` (Encrypt-then-MAC) bound to the exact protocol version, direction (`hello`/`cmd`/`out-<seq>`/`file-push-<seq>`/`file-pull-<seq>`), and sequence number. The relay only sees opaque 24-hex channel URLs and authenticated ciphertext. Tampered or replayed frames are silently dropped.
- **Does `ai0` leave a persistent backdoor or background service?**
  No. It never touches `systemd`, `launchd`, `cron`, Registry Run keys, or Scheduled Tasks. Sessions stop on agent `close`, idle timeout (`1800s` default), manual `kill` / `Stop-Process`, or reboot, removing their temp directory and PID file on exit.
- **Can child commands read my `AI0_SID` or `AI0_KEY`?**
  No. Both `ai0.sh` and `ai0.ps1` scrub `AI0_SID` and `AI0_KEY` from the child command environment before executing any command.
- **What if I want to manually approve every command and file transfer?**
  Pass `--prompt` (Linux/macOS) or `-Prompt` (Windows). The runner stays in the foreground and prompts `[y]es / [N]o / [a]lways / [q]uit` before each command or transfer.
- **What if I don't want to use the public `ppng.io` relay?**
  Run your own Piping Server in one command (see below) and pass `--relay https://your-relay.example.com`.

---

## Manual / CLI Reference

Under the hood, the skill drives `skills/ai0/scripts/ai0-agent.sh`:

```sh
sh skills/ai0/scripts/ai0-agent.sh init  --repo erayarslan/ai0
sh skills/ai0/scripts/ai0-agent.sh wait  <STATE_FILE> 300
sh skills/ai0/scripts/ai0-agent.sh exec  <STATE_FILE> "uname -a" 60
sh skills/ai0/scripts/ai0-agent.sh push  <STATE_FILE> ./local.bin /tmp/remote.bin
sh skills/ai0/scripts/ai0-agent.sh pull  <STATE_FILE> /tmp/remote.bin ./downloaded.bin
sh skills/ai0/scripts/ai0-agent.sh close <STATE_FILE>
```

---

## Self-Hosting the Relay (Optional)

Swap `https://ppng.io` for your own private Piping Server anytime:
```sh
docker run -d --restart=always -p 8080:8080 nwtgck/piping-server
```
Then pass `--relay https://your-relay.example.com` (or `AI0_RELAY=...`) to both `ai0-agent.sh init` and `ai0.sh` / `ai0.ps1`.

---

## Testing

```sh
bash tests/test_e2e.sh
```
Runs POSIX syntax checks, offline Encrypt-then-MAC + tamper/replay + cross-runtime HMAC verification, a live 13-check streaming & binary `push`/`pull` session over `https://ppng.io`, and a real PTY-close `SIGHUP` detached background survival test.

---

## License

[MIT](LICENSE)
