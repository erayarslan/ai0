---
name: ai0
description: >-
  Connect to a remote target computer over an end-to-end encrypted, zero-account
  HTTPS rendezvous relay (`ppng.io` or custom Piping Server) when the user runs
  a single `curl` / PowerShell one-liner on that machine. Use when the user asks
  to summon the agent onto another PC, run commands on a remote host without SSH,
  or start/manage an `ai0` remote shell session.
---

# ai0 — Remote Agent Shell Interface

`ai0` lets any AI agent run commands on a user-authorized remote computer (Linux, macOS, or Windows) with **zero accounts, zero server setup, and zero compiled binaries**. All commands and outputs are encrypted end-to-end (AES-256-CBC + HMAC-SHA256 Encrypt-then-MAC with per-sequence opaque channel IDs).

## Helper Script

All protocol and crypto details are encapsulated in [scripts/ai0-agent.sh](./scripts/ai0-agent.sh) (requires only `sh`, `curl`, and `openssl`).

## Workflow

### 1. Start a session (`init`)

Run `init` to generate a fresh 128-bit session ID (`SID`), 256-bit key (`KEY`), and a private `0600` state file in `/tmp`:

```sh
sh ./scripts/ai0-agent.sh init --repo erayarslan/ai0
```

*(Pass `--relay https://...` if the user wants a self-hosted Piping Server instead of the default `https://ppng.io`.)*

Give the user the printed copy-paste one-liner for their target OS (Linux/macOS or Windows PowerShell). Do **not** log or commit the state file.

### 2. Wait for the target PC to connect (`wait`)

Start `wait` immediately (in the background or with a sufficient timeout) while the user runs the one-liner on the target PC:

```sh
sh ./scripts/ai0-agent.sh wait <STATE_FILE> 300
```

When the user connects, `wait` verifies the encrypted handshake and prints the target's `OS`, `ARCH`, `HOST`, `USER`, `CWD`, `SHELL`, and `MODE` (`approval` or `auto`).

### 3. Run commands on the target PC (`exec`)

Once connected, execute commands sequentially using `<STATE_FILE>`:

```sh
sh ./scripts/ai0-agent.sh exec <STATE_FILE> "<command>" [timeout_sec]
```

- Output format:
  ```text
  EXIT=<exit_code>
  CWD=<current_working_directory>
  ---
  <stdout + stderr>
  ```
- Working directory (`CWD`) persists across commands (`cd /path` carries over).
- Match command syntax to the target `OS`/`SHELL` reported during `wait` (POSIX/bash on Linux/macOS; PowerShell on Windows).
- Run commands **one at a time** per session (channels are strictly ordered by sequence number to prevent replay/reordering).
- If the target user rejects a command in approval mode, `EXIT=126` is returned — respect their decision and ask before retrying.

### 4. Close the session (`close`)

Always close the session when finished (or when the user asks to disconnect):

```sh
sh ./scripts/ai0-agent.sh close <STATE_FILE>
```

This sends an authenticated `__AI0_CLOSE__` signal to terminate the target runner cleanly and deletes `<STATE_FILE>`.

## Safety Guidelines

- **Never run destructive or irreversible commands** (`rm -rf`, disk formatting, firewall lockouts, reboot/shutdown, credential exfiltration) without explicit user confirmation in chat first.
- Keep commands concise, non-interactive (avoid pagers like `less` or interactive editors like `vim`), and bounded in output size.
- If `exec` reports `EXIT=130` (`disconnected by target user`), stop sending commands and report the disconnect to the user.
