# `ai0` — Bring Any AI Agent to Any Machine in One Command

Zero accounts. Zero servers to deploy. Zero compiled binaries. End-to-end encrypted.

`ai0` connects **any AI coding agent** (Antigravity, Claude Code, Codex, OpenCode, Cursor, etc.) to a target **Linux, macOS, or Windows** machine over an HTTPS rendezvous relay (default: public [`ppng.io`](https://github.com/nwtgck/piping-server), or any self-hosted Piping Server).

```text
 [Any AI Agent]              [HTTPS Rendezvous Relay]               [Target PC]
  skills/ai0/SKILL.md   <──  https://ppng.io/<opaque-ch>   ──>   ai0.sh / ai0.ps1
  (sh + curl + openssl)      E2EE AES-256-CBC + HMAC-SHA256      (sh+curl / PowerShell)
```

---

## Quick Start

### 1. Give the skill to your AI agent
Copy `skills/ai0/` into your agent's skill directory (e.g. `.agents/skills/ai0/` or `~/.gemini/config/skills/ai0/` or `~/.claude/skills/ai0/`).

### 2. Ask your agent to start an `ai0` session
The agent runs:
```sh
sh skills/ai0/scripts/ai0-agent.sh init --repo erayarslan/ai0
```
and gives you a single one-liner containing a fresh 128-bit `SID` and 256-bit `KEY`.

### 3. Run the one-liner on the target PC

**Linux / macOS** (requires only `sh`, `curl`, `openssl`):
```sh
sh -c "$(curl -fsSL https://raw.githubusercontent.com/erayarslan/ai0/main/ai0.sh)" _ <SID> <KEY>
```

**Windows 10/11 PowerShell** (zero dependencies — built-in `.NET` crypto & HTTP):
```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/erayarslan/ai0/main/ai0.ps1))) <SID> <KEY>
```

By default, the target PC prints every command and prompts **`[y]es / [N]o / [a]lways / [q]uit`** before running it. Pass `--auto` (or `-Auto` on Windows) only for trusted unattended sessions. Press **`Ctrl+C`** at any time to disconnect immediately.

---

## Security Design

- **End-to-End Authenticated Encryption (Encrypt-then-MAC)**:
  - Domain-separated keys derived from the 256-bit session key: `ENC_KEY = SHA256("ai0-enc:" + KEY)` and `MAC_KEY = SHA256("ai0-mac:" + KEY)`.
  - Fresh 128-bit CSPRNG IV per message, `AES-256-CBC` ciphertext, authenticated with `HMAC-SHA256` over `v1:<direction>:<seq>:<iv>:<ct_b64>`.
  - Byte-identical across Linux OpenSSL, macOS LibreSSL, and Windows PowerShell `.NET`.
- **Replay & Direction Protection**: Every packet binds both `direction` (`hello`/`cmd`/`out`) and monotonic `seq` inside the MAC.
- **Opaque Rendezvous Channels**: Channel paths are derived as `SHA256("ai0-ch:" + SID + ":" + dir + ":" + seq)[0:24]`, so the relay cannot even correlate consecutive turns of a session.
- **Credentials Never Touch GitHub URLs**: `<SID>` and `<KEY>` are passed as local CLI args (or `AI0_SID`/`AI0_KEY` env vars), never in the script download URL.
- **Human-in-the-Loop Default**: Target runner defaults to interactive `/dev/tty` approval for every command.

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
Runs offline crypto & tamper-rejection tests, cross-implementation verification against Python/OpenSSL (matching `ai0.ps1`'s `.NET` math), and a live end-to-end encrypted session over `https://ppng.io`.
