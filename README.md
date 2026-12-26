# `ai0` — Bring Any AI Agent to Any Machine in One Command

Zero accounts. Zero servers to deploy. Zero compiled binaries. End-to-end encrypted with live output streaming and binary file transfer.

`ai0` connects **any AI coding agent** (Antigravity, Claude Code, Codex, OpenCode, Cursor, etc.) to a target **Linux, macOS, or Windows** machine over an HTTPS rendezvous relay (default: public [`ppng.io`](https://github.com/nwtgck/piping-server), or any self-hosted Piping Server).

```text
 [Any AI Agent]              [HTTPS Rendezvous Relay]               [Target PC]
  skills/ai0/SKILL.md   <──  https://ppng.io/<opaque-ch>   ──>   ai0.sh / ai0.ps1
  (sh + curl + openssl)      E2EE AES-256-CBC + HMAC-SHA256      (sh+curl / PowerShell)
```

---

## Features

- **Zero accounts / zero binaries**: Pure POSIX `sh` + `curl` + `openssl` on Linux & macOS; pure built-in `.NET` PowerShell on Windows 10/11.
- **Full output coverage**:
  - **Live chunked streaming** (`TYPE=CHUNK` → `TYPE=END`): streams `stdout` + `stderr` in real time every ~1 s (or 32 KiB) while long commands run, with zero extra round-trips for fast commands (1 single packet).
  - **Target-enforced timeouts & full process-tree cleanup**: hung or infinite commands (`tail -f`, `ping`) kill the entire child tree (`setsid` + recursive `pgrep` on Unix, `taskkill /T /F` on Windows), returning all partial output + `EXIT=124` + `TIMED_OUT=1`.
  - **Resilient sequencing**: agent persists `AI0_SEQ + 1` immediately upon command delivery so aborted waits never desync the session; failed mid-stream chunk sends never drop buffered bytes.
  - **Large outputs & edge cases**: temp-file streaming avoids `ARG_MAX`, preserves trailing `#` comments, handles outputs without trailing newlines, and persists `CWD` across turns.
- **Binary-safe E2EE `push` / `pull` file transfer**: upload or download arbitrary binary files directly over encrypted rendezvous channels with end-to-end SHA-256 integrity checks and target approval prompts.
- **End-to-End Authenticated Encryption (Encrypt-then-MAC)**:
  - Domain-separated keys: `ENC_KEY = SHA256("ai0-enc:" + KEY)`, `MAC_KEY = SHA256("ai0-mac:" + KEY)`.
  - Fresh 128-bit CSPRNG IV per frame, `AES-256-CBC` ciphertext, authenticated with `HMAC-SHA256` over `v1:<direction>:<seq>:<iv>:<ct_b64>`.
  - Byte-identical across Linux OpenSSL, macOS LibreSSL, and Windows PowerShell `.NET`.
  - Opaque 24-hex per-frame channel paths (`SHA256("ai0-ch:" + SID + ":" + dir + ":" + seq)[0:24]`).
- **Ephemeral Background Mode (Default)**: Target runner detaches immediately, survives closing the terminal (`SIGHUP`-immune on Linux/macOS, hidden detached process on Windows), prints its PID, log path, and stop command, and **never persists across reboots** (no systemd/launchd/registry daemon). Pass `--fg` (or `-Fg` on Windows) to stay in the foreground with interactive `[y]es / [N]o / [a]lways / [q]uit` per-command approval.

---

## Quick Start

### 1. Install the `ai0` skill (give this prompt to your AI agent)

Paste this prompt into any AI coding agent (Antigravity, Claude Code, Codex, OpenCode, Cursor, etc.):

```text
Install the ai0 skill from https://github.com/erayarslan/ai0 (folder `skills/ai0`) into your skills directory so you can use it to connect to remote computers.
```

*(Manual alternative: copy `skills/ai0/` into `.agents/skills/ai0/`, `~/.gemini/config/skills/ai0/`, or `~/.claude/skills/ai0/`.)*

### 2. Start a session (give this prompt to your AI agent)

```text
Start an ai0 session so I can connect you to my other computer.
```

Your agent will generate a fresh 128-bit `SID` and 256-bit `KEY`, wait for the encrypted handshake, and print a single one-liner for you to copy.

### 3. Run the one-liner on the target PC

Paste the command your agent gave you on the target computer:

**Linux / macOS**:
```sh
sh -c "$(curl -fsSL https://raw.githubusercontent.com/erayarslan/ai0/main/ai0.sh)" _ <SID> <KEY>
```
*(Detaches in the background so you can close the terminal; pass `--fg` for foreground `[y/N/a/q]` approval mode.)*

**Windows 10/11 PowerShell**:
```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/erayarslan/ai0/main/ai0.ps1))) <SID> <KEY>
```
*(Spawns a detached hidden process so you can close PowerShell; pass `-Fg` for foreground `[y/N/a/q]` approval mode.)*

*(Credentials `<SID>` and `<KEY>` are passed locally after the download command, never inside GitHub URLs. You can also pass them via `AI0_SID` and `AI0_KEY` env vars.)*

### 4. Ask your agent to work on the target PC

Once connected, just talk to your agent normally, for example:
- *"Check disk usage and active Docker containers on the target PC."*
- *"Pull `/var/log/app.log` to my local workspace and inspect the errors."*
- *"Close the ai0 session when you're done."*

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
Runs syntax checks, offline Encrypt-then-MAC + tamper/replay + cross-runtime HMAC tests, and a live end-to-end streaming session over `https://ppng.io` (fast output, no-newline output, stderr + exit codes, persistent `CWD`, multi-chunk live streaming, target-enforced timeout with partial output recovery, >64 KiB output, binary `push`/`pull` with SHA-256 verification, missing-file error handling, and post-abort sequence resilience).
