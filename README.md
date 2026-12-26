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
- **Human-in-the-Loop Default**: Target terminal prints every command and file transfer and prompts `[y]es / [N]o / [a]lways / [q]uit` on `/dev/tty` unless started with `--auto` / `-Auto`. Press `Ctrl+C` at any time to disconnect immediately.

---

## Quick Start

### 1. Give the skill to your AI agent
Copy `skills/ai0/` into your agent's skill directory (e.g. `.agents/skills/ai0/`, `~/.gemini/config/skills/ai0/`, or `~/.claude/skills/ai0/`).

### 2. Ask your agent to start an `ai0` session
```sh
sh skills/ai0/scripts/ai0-agent.sh init --repo erayarslan/ai0
```

### 3. Run the one-liner on the target PC

**Linux / macOS**:
```sh
sh -c "$(curl -fsSL https://raw.githubusercontent.com/erayarslan/ai0/main/ai0.sh)" _ <SID> <KEY>
```

**Windows 10/11 PowerShell**:
```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/erayarslan/ai0/main/ai0.ps1))) <SID> <KEY>
```

*(Credentials `<SID>` and `<KEY>` are passed locally after the download command, never inside GitHub URLs. You can also pass them via `AI0_SID` and `AI0_KEY` env vars.)*

### 4. Agent commands
```sh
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
