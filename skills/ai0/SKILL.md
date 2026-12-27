---
name: ai0
description: >-
  Connect to a remote target computer over an end-to-end encrypted, zero-account
  HTTPS rendezvous relay (`ppng.io`, automatic `ntfy.sh` fallback, or custom
  Piping/ntfy Server) when the user runs a single `curl` / PowerShell one-liner
  on that machine. Use when the user asks to summon the agent onto another PC,
  run commands or transfer files on a remote host without SSH, or start/manage
  an `ai0` remote shell session.
---

# ai0 — Remote Agent Shell & File Interface

`ai0` lets any AI agent run commands and transfer files on a user-authorized remote computer (Linux, macOS, or Windows) with **zero accounts, zero server setup, and zero compiled binaries**. All traffic is end-to-end encrypted (AES-256-CBC + HMAC-SHA256 Encrypt-then-MAC with opaque per-frame channel IDs), with **live chunked output streaming**, **target-enforced timeouts**, and **SHA-256-verified binary `push` / `pull`**.

## Helper Scripts

All protocol and crypto details are encapsulated in two wire-identical zero-dependency controllers inside `<skill-dir>/scripts/`:
- **Linux / macOS / Git Bash / WSL**: [scripts/ai0-agent.sh](./scripts/ai0-agent.sh) (uses `sh`, `curl`, `openssl`)
- **Native Windows PowerShell** (no Git Bash/WSL needed): [scripts/ai0-agent.ps1](./scripts/ai0-agent.ps1) (uses built-in `.NET` — invoke with `powershell -NoProfile -ExecutionPolicy Bypass -File <skill-dir>/scripts/ai0-agent.ps1 <subcommand> ...`)

Always resolve `<skill-dir>/scripts/ai0-agent.{sh,ps1}` relative to the directory containing this `SKILL.md` file (not the user's current project directory). Both scripts accept the exact same subcommands (`init`, `wait`, `exec`, `push`, `pull`, `close`) and flags.

## Workflow

### 1. Start a session (`init`) & start watching (`wait`) immediately

Run `init`:

```sh
# Linux / macOS / Git Bash:
sh <skill-dir>/scripts/ai0-agent.sh init --repo erayarslan/ai0

# Native Windows PowerShell:
powershell -NoProfile -ExecutionPolicy Bypass -File <skill-dir>/scripts/ai0-agent.ps1 init --repo erayarslan/ai0
```

*(Uses `https://ppng.io` by default with automatic E2EE fallback to `https://ntfy.sh` if `ppng.io` is unreachable. Pass `--relay https://...` to force `https://ntfy.sh` or a self-hosted Piping/ntfy server; custom relays disable public fallback automatically.)*

**Immediately start `wait` as a background / async shell command in the SAME turn BEFORE replying to the user** (so the relay is already listening and your runtime wakes you up automatically the moment the target PC connects):

```sh
sh <skill-dir>/scripts/ai0-agent.sh wait <STATE_FILE> 300
```
*(On native Windows without `sh`, use `powershell -NoProfile -ExecutionPolicy Bypass -File <skill-dir>/scripts/ai0-agent.ps1 ...` for `wait`, `exec`, `push`, `pull`, and `close`.)*

Then reply to the user with **ALL THREE ready-to-copy fenced code blocks** (one for **Linux / macOS**, one for **Windows PowerShell**, and the **Session token** to paste at the hidden prompt so credentials never enter shell history or `ps aux`):

- **Linux / macOS**:
  ```sh
  curl -fsSL https://raw.githubusercontent.com/erayarslan/ai0/main/ai0.sh | sh
  ```
- **Windows (PowerShell)**:
  ```powershell
  & ([scriptblock]::Create((irm https://raw.githubusercontent.com/erayarslan/ai0/main/ai0.ps1)))
  ```
- **Session token** *(paste when prompted — input is hidden)*:
  ```text
  <SID>:<KEY>
  ```

*(Use the **exact default commands printed by `init`** as-is — default mode is detached background with auto-approve and automatic terminal close. Do **NOT** add `--prompt`/`-Prompt`, `--fg`/`-Fg`, or `--keep-open`/`-KeepOpen`, and do not tell the user to keep the terminal open, unless the user explicitly asks for manual per-command approval or foreground mode. Include any `--relay`/`-Relay` flag printed by `init` if a custom relay was used, replace `<SID>:<KEY>` with the exact `TOKEN` printed by `init`, and do **not** log or commit the `0600` state file.)*

**Important**: Do **NOT** tell the user "tell me when you're connected" — end your turn cleanly after starting the background `wait` command so you automatically wake up and report the connected host (`USER@HOST`, `OS`, `CWD`) as soon as `wait` outputs `CONNECTED=1`.

### 2. Connection handshake (`wait` output)

When the background `wait` command completes, it prints `CONNECTED=1`, `PROTO`, `FEATURES`, `OS`, `ARCH`, `HOST`, `USER`, `CWD`, `SHELL`, and `MODE` (`background`, `auto`, or `approval`). Report the connected machine to the user and proceed immediately with any pending task.

By default, target runners detach into an ephemeral background process with auto-approve enabled, automatically close the launching terminal, and exit cleanly on `close`, idle timeout, `kill`, or reboot (`--keep-open` / `-KeepOpen` keeps the terminal open in background mode; `--fg` / `-Fg` runs in the foreground with auto-approve; `--prompt` / `-Prompt` enables interactive per-command approval).

### 3. Run commands on the target PC (`exec`)

```sh
sh <skill-dir>/scripts/ai0-agent.sh exec <STATE_FILE> "<command>" [timeout_sec]
```

- **Live streaming output**: `stdout` + `stderr` stream to the agent as chunks arrive (flush ~1 s or 32 KiB; fast commands arrive in 1 packet), followed by:
  ```text
  <live streamed stdout + stderr>
  ---
  EXIT=<exit_code>
  TIMED_OUT=<0|1>
  CWD=<current_working_directory>
  CHUNKS=<frame_count>
  ```
- **Target-enforced timeouts**: `timeout_sec` (default `60`) is enforced on the target PC. Hung/infinite commands (`tail -f`, `ping`) have their full process tree killed cleanly, delivering all partial output + `EXIT=124` + `TIMED_OUT=1` without desyncing the session.
- **Persistent working directory**: `CWD` persists across commands (`cd /path` carries over). Environment variables do not persist across turns.
- **Resilient sequencing**: Sequence state advances immediately upon command delivery, so even an aborted agent wait stays synced for subsequent calls.
- Match command syntax to the target `OS`/`SHELL` reported during `wait`. Run operations sequentially (one at a time per session).

### 4. Transfer files (`push` / `pull`)

Binary-safe, end-to-end encrypted, SHA-256-verified file transfers (relative remote paths resolve against the target's current `CWD`; both respect target approval mode):

```sh
# Upload local file -> target PC
sh <skill-dir>/scripts/ai0-agent.sh push <STATE_FILE> <local_file> <remote_path> [timeout_sec]

# Download target PC file -> local file
sh <skill-dir>/scripts/ai0-agent.sh pull <STATE_FILE> <remote_path> <local_file> [timeout_sec]
```

### 5. Close the session (`close`)

Always close the session when finished:

```sh
sh <skill-dir>/scripts/ai0-agent.sh close <STATE_FILE>
```

## Safety Guidelines

- **Never run destructive or irreversible commands** (`rm -rf`, disk formatting, firewall lockouts, reboot/shutdown, credential exfiltration) without explicit user confirmation in chat first.
- Avoid full-screen TUI programs (`vim`, `less`, `htop`); for streaming logs or pings, choose an explicit `timeout_sec` (e.g. `10`).
- If `exec`/`push`/`pull` reports `EXIT=126`, the target user rejected the action — respect it and ask before retrying.
- If `EXIT=130` is reported (`disconnected by target user`), stop sending commands and report the disconnect.
