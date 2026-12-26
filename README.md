# ai0

[![CI](https://github.com/erayarslan/ai0/actions/workflows/ci.yml/badge.svg)](https://github.com/erayarslan/ai0/actions/workflows/ci.yml)
[![Security Lint](https://github.com/erayarslan/ai0/actions/workflows/security.yml/badge.svg)](https://github.com/erayarslan/ai0/actions/workflows/security.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/erayarslan/ai0/badge)](https://scorecard.dev/viewer/?uri=github.com/erayarslan/ai0)
[![License: MIT](https://img.shields.io/badge/License-MIT-gray.svg)](LICENSE)
[![Platforms](https://img.shields.io/badge/Linux%20%7C%20macOS%20%7C%20Windows-blue.svg)](#quick-start)

**Bring any AI coding agent to another computer in one command.**
No accounts. No servers to set up. Nothing to install. End-to-end encrypted.

Works with Antigravity, Claude Code, Codex, OpenCode, Cursor, or any agent that supports skills.

<p align="center">
  <img src="assets/demo.gif" alt="ai0 demo" width="900" />
</p>

---

## Quick Start

### 1. Install (or update) the skill

Give this prompt to your AI agent:

**Install**:
```text
Install the ai0 skill from https://github.com/erayarslan/ai0 (folder `skills/ai0`) into your skills directory so you can use it to connect to remote computers.
```

**Update to latest**:
```text
Update your installed ai0 skill to the latest version from https://github.com/erayarslan/ai0 (folder `skills/ai0`).
```

Or install via CLI:
```sh
npx skills add erayarslan/ai0
```

### 2. Start a session

Ask your agent:
```text
Start an ai0 session so I can connect you to my other computer.
```

Your agent will generate a fresh one-time session token and reply with ready-to-copy **Linux / macOS** and **Windows** commands plus the token to paste.

### 3. Run the command on the other PC & paste the token

**Linux / macOS**:
```sh
curl -fsSL https://raw.githubusercontent.com/erayarslan/ai0/main/ai0.sh | sh
```

**Windows (PowerShell)**:
```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/erayarslan/ai0/main/ai0.ps1)))
```

When prompted (`[ai0] Paste session token (hidden):`), paste the `<SID>:<KEY>` token from your agent and hit Enter. The token is hidden while pasted — it never enters shell history or process lists — and `ai0` detaches into the background and closes the terminal automatically.

### 4. Ask your agent to work — or stop the session

Once connected, just ask normally:
- *"Check disk space and running Docker containers on that machine."*
- *"Pull `/var/log/app.log` here and find what's failing."*
- *"Upload `./fix.sh` to `/tmp/fix.sh` and run it."*

**Close / kill the session**:
```text
Close and kill the ai0 session.
```

You can also stop it locally on the remote PC anytime with `kill <PID>` (Linux/macOS) or `Stop-Process -Id <PID>` (Windows).

---

## Why ai0?

- **Zero setup on the target PC**: uses only built-in tools (`sh`/`curl`/`openssl` on Linux & macOS, stock PowerShell on Windows).
- **Works anywhere**: connects over outbound HTTPS, so no SSH setup, port forwarding, or VPN accounts are needed.
- **Background by default, never permanent**: survives closing your terminal, but stops on `close`, idle timeout, `kill`, or reboot.
- **Full shell + file transfer**: live command output, automatic command timeouts, persistent working directory, and file upload/download.
- **End-to-end encrypted**: traffic passes through [`ppng.io`](https://github.com/nwtgck/piping-server) (with automatic fallback to [`ntfy.sh`](https://ntfy.sh) if `ppng.io` is unreachable, or your own relay), which only ever sees encrypted data.
- **100% auditable, zero binaries**: no compiled binaries, no dependencies, and no obfuscation — just plain POSIX shell and pure 7-bit ASCII PowerShell you (or your agent) can inspect in two minutes. See [SECURITY.md](SECURITY.md) for the full threat model, commit/tag pinning (`--ref`), and manual approval mode (`--prompt` / `-Prompt`).

---

## FAQ

- **Can the relay read my commands or files?**
  No. Everything is end-to-end encrypted (AES-256-CBC + HMAC-SHA256) with a fresh key generated per session.
- **Does it stay installed after a reboot?**
  No. Nothing is added to startup, cron, systemd, or the Windows Registry.
- **Does the session key end up in shell history or `ps`?**
  No. The runner reads `<SID>:<KEY>` from a hidden `/dev/tty` (`stty -echo`) or PowerShell `Read-Host -AsSecureString` prompt, so secrets never touch shell history or process arguments.
- **Can I approve each command manually instead of auto-approve?**
  Yes — add `--prompt` on Linux/macOS (`curl ... | sh -s -- --prompt`) or `-Prompt` on Windows to confirm every command interactively. Add `--fg` / `-Fg` to keep logs visible in the foreground, or `--keep-open` / `-KeepOpen` to keep the terminal open in background mode.
- **What if `ppng.io` is down or blocked?**
  `ai0` automatically falls back to [`ntfy.sh`](https://ntfy.sh) (still 100% E2EE). You can also use `ntfy.sh` directly (`--relay https://ntfy.sh`) or self-host your own Piping Server in one Docker command:
  ```sh
  docker run -d --restart=always -p 8080:8080 nwtgck/piping-server
  ```
  Then pass `--relay https://your-relay.example.com` (or `-Relay` on Windows) — fallback to public relays is disabled automatically whenever you specify a custom relay.

---

<details>
<summary><strong>Manual CLI &amp; Testing</strong></summary>

Under the hood, the skill uses `skills/ai0/scripts/ai0-agent.sh` (Linux/macOS/Git Bash) or `skills/ai0/scripts/ai0-agent.ps1` (native Windows PowerShell):

```sh
# Linux / macOS / Git Bash
sh skills/ai0/scripts/ai0-agent.sh init  --repo erayarslan/ai0
sh skills/ai0/scripts/ai0-agent.sh wait  <STATE_FILE> 300
sh skills/ai0/scripts/ai0-agent.sh exec  <STATE_FILE> "uname -a" 60
sh skills/ai0/scripts/ai0-agent.sh push  <STATE_FILE> ./local.bin /tmp/remote.bin
sh skills/ai0/scripts/ai0-agent.sh pull  <STATE_FILE> /tmp/remote.bin ./downloaded.bin
sh skills/ai0/scripts/ai0-agent.sh close <STATE_FILE>

# Native Windows PowerShell (same subcommands & flags)
powershell -NoProfile -ExecutionPolicy Bypass -File skills/ai0/scripts/ai0-agent.ps1 init --repo erayarslan/ai0
```

Run the live end-to-end test suite:
```sh
bash tests/test_e2e.sh
```

</details>

---

## License

[MIT](LICENSE)
