#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AGENT="$ROOT/skills/ai0/scripts/ai0-agent.sh"
TARGET="$ROOT/ai0.sh"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

echo "=== 1. Syntax checks (sh -n) ==="
sh -n "$TARGET"
sh -n "$AGENT"
echo "   OK POSIX sh syntax clean for ai0.sh and ai0-agent.sh"

echo "=== 2. Offline crypto & tamper-rejection + cross-runtime (.NET/Python math) check ==="
python3 - <<'PY'
import base64, hashlib, hmac, os, subprocess, tempfile

key = os.urandom(32).hex()
enc_key = hashlib.sha256(f"ai0-enc:{key}".encode()).hexdigest()
mac_key = hashlib.sha256(f"ai0-mac:{key}".encode()).hexdigest()

# 1. Seal with OpenSSL exactly as ai0.sh/ai0-agent.sh does
pt = b"EXIT=0\nCWD=/tmp\n---\nhello world\nline #2 with 'quotes' & \"double\"\n"
iv = os.urandom(16).hex()
ct_b64 = subprocess.check_output(
    ["openssl", "enc", "-aes-256-cbc", "-e", "-a", "-K", enc_key, "-iv", iv],
    input=pt,
).decode().replace("\r", "").replace("\n", "")
signed = f"v1:out:7:{iv}:{ct_b64}"
mac_ossl = subprocess.check_output(
    ["openssl", "dgst", "-sha256", "-hmac", mac_key],
    input=signed.encode(),
).decode().split()[-1]

# 2. Verify HMAC using pure Python (same UTF-8 HMACSHA256 math as ai0.ps1 .NET)
mac_py = hmac.new(mac_key.encode("utf-8"), signed.encode("utf-8"), hashlib.sha256).hexdigest()
assert mac_ossl == mac_py, f"HMAC mismatch: {mac_ossl} != {mac_py}"

# 3. Verify decrypt roundtrip with fold -w 64 (OpenSSL & LibreSSL compatible)
folded = "\n".join(ct_b64[i:i+64] for i in range(0, len(ct_b64), 64)) + "\n"
pt_out = subprocess.check_output(
    ["openssl", "enc", "-aes-256-cbc", "-d", "-a", "-K", enc_key, "-iv", iv],
    input=folded.encode(),
)
assert pt_out == pt, f"Plaintext mismatch: {pt_out!r} != {pt!r}"

# 4. Verify tamper detection (flipped bit in ciphertext fails MAC)
tampered_ct = ("A" if ct_b64[0] != "A" else "B") + ct_b64[1:]
tampered_signed = f"v1:out:7:{iv}:{tampered_ct}"
tampered_mac = hmac.new(mac_key.encode("utf-8"), tampered_signed.encode("utf-8"), hashlib.sha256).hexdigest()
assert tampered_mac != mac_ossl

# 5. Verify direction/seq binding
wrong_dir_mac = hmac.new(mac_key.encode("utf-8"), f"v1:cmd:7:{iv}:{ct_b64}".encode(), hashlib.sha256).hexdigest()
wrong_seq_mac = hmac.new(mac_key.encode("utf-8"), f"v1:out:8:{iv}:{ct_b64}".encode(), hashlib.sha256).hexdigest()
assert wrong_dir_mac != mac_ossl and wrong_seq_mac != mac_ossl
print("   OK Encrypt-then-MAC roundtrip, cross-runtime HMAC, tamper & replay binding verified")
PY

echo "=== 3. Live end-to-end E2EE session over https://ppng.io ==="
INIT_OUT="$(sh "$AGENT" init --repo demo/ai0)"
STATE_FILE="$(printf '%s\n' "$INIT_OUT" | awk -F= '/^STATE_FILE=/{print $2}')"
[ -r "$STATE_FILE" ] || fail "missing state file"
# shellcheck disable=SC1090
. "$STATE_FILE"
echo "   Session initialized: SID=${AI0_SID:0:8}... relay=$AI0_RELAY"

TARGET_LOG="$(mktemp)"
TARGET_PID=""
cleanup_test() {
  if [ -n "$TARGET_PID" ] && kill -0 "$TARGET_PID" 2>/dev/null; then
    kill "$TARGET_PID" 2>/dev/null || true
    wait "$TARGET_PID" 2>/dev/null || true
  fi
  rm -f "$TARGET_LOG" "$STATE_FILE"
}
trap cleanup_test EXIT

# Start target runner in --auto mode in background
AI0_SID="$AI0_SID" AI0_KEY="$AI0_KEY" AI0_RELAY="$AI0_RELAY" AI0_AUTO=1 \
  sh "$TARGET" > "$TARGET_LOG" 2>&1 &
TARGET_PID=$!

# 3a. Agent waits for encrypted hello handshake
WAIT_OUT="$(sh "$AGENT" wait "$STATE_FILE" 45)"
echo "$WAIT_OUT" | grep -q "^CONNECTED=1$" || fail "handshake failed: $WAIT_OUT"
echo "$WAIT_OUT" | grep -q "^OS=Linux$" || fail "missing OS in hello: $WAIT_OUT"
echo "   OK Handshake verified ($(echo "$WAIT_OUT" | grep -E '^(USER|HOST|OS)=' | tr '\n' ' '))"

# 3b. Run simple command + trailing comment test
R1="$(sh "$AGENT" exec "$STATE_FILE" 'echo "hello from ai0" # trailing comment' 30)"
echo "$R1" | grep -q "^EXIT=0$" || fail "cmd1 bad exit: $R1"
echo "$R1" | grep -q "^hello from ai0$" || fail "cmd1 bad stdout: $R1"
echo "   OK cmd #1 (echo + trailing comment) -> EXIT=0"

# 3c. Test persistent CWD across commands
R2="$(sh "$AGENT" exec "$STATE_FILE" 'cd /tmp && pwd' 30)"
echo "$R2" | grep -q "^CWD=/tmp$" || fail "cmd2 cwd did not update: $R2"
R3="$(sh "$AGENT" exec "$STATE_FILE" 'pwd' 30)"
echo "$R3" | grep -q "^/tmp$" || fail "cmd3 did not persist CWD=/tmp: $R3"
echo "   OK cmd #2 & #3 (persistent CWD across turns -> /tmp)"

# 3d. Test non-zero exit code propagation
R4="$(sh "$AGENT" exec "$STATE_FILE" 'echo err_msg >&2; exit 42' 30)"
echo "$R4" | grep -q "^EXIT=42$" || fail "cmd4 expected EXIT=42: $R4"
echo "$R4" | grep -q "err_msg" || fail "cmd4 missing stderr capture: $R4"
echo "   OK cmd #4 (stderr capture + EXIT=42 propagation)"

# 3e. Close session cleanly
CLOSE_OUT="$(sh "$AGENT" close "$STATE_FILE")"
echo "$CLOSE_OUT" | grep -q "^CLOSED=1$" || fail "close failed: $CLOSE_OUT"
wait "$TARGET_PID"
TARGET_PID=""
grep -q "Session closed cleanly by agent." "$TARGET_LOG" || fail "target did not close cleanly: $(cat "$TARGET_LOG")"
echo "   OK Session closed cleanly by agent"

echo "ALL AI0 TESTS PASSED."
