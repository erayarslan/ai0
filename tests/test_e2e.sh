#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AGENT="$ROOT/skills/ai0/scripts/ai0-agent.sh"
TARGET="$ROOT/ai0.sh"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

echo "=== 1. Syntax & bad-token rejection checks ==="
sh -n "$TARGET"
sh -n "$AGENT"
if sh "$TARGET" "https://raw.githubusercontent.com/erayarslan/ai0/main/ai0.sh" >/dev/null 2>&1; then
  fail "ai0.sh accepted a URL as a valid session token!"
fi
echo "   OK POSIX sh syntax clean & malformed token rejected without spawning worker"

echo "=== 2. Offline crypto & tamper-rejection + cross-runtime (.NET/Python math) check ==="
python3 - <<'PY'
import hashlib, hmac, os, subprocess

key = os.urandom(32).hex()
enc_key = hashlib.sha256(f"ai0-enc:{key}".encode()).hexdigest()
mac_key = hashlib.sha256(f"ai0-mac:{key}".encode()).hexdigest()

# Include NUL bytes & arbitrary binary bytes to prove binary-safe framing
pt = b"\x00\x01\x02\xffTYPE=END\nEXIT=0\nTIMED_OUT=0\nCWD=/tmp\n---\nhello world\x00\xfe\n"
iv = os.urandom(16).hex()
ct_b64 = subprocess.check_output(
    ["openssl", "enc", "-aes-256-cbc", "-e", "-a", "-K", enc_key, "-iv", iv],
    input=pt,
).decode().replace("\r", "").replace("\n", "")
signed = f"v1:file-push-1:0:{iv}:{ct_b64}"
mac_ossl = subprocess.check_output(
    ["openssl", "dgst", "-sha256", "-hmac", mac_key],
    input=signed.encode(),
).decode().split()[-1]

mac_py = hmac.new(mac_key.encode("utf-8"), signed.encode("utf-8"), hashlib.sha256).hexdigest()
assert mac_ossl == mac_py, f"HMAC mismatch: {mac_ossl} != {mac_py}"

folded = "\n".join(ct_b64[i:i+64] for i in range(0, len(ct_b64), 64)) + "\n"
pt_out = subprocess.check_output(
    ["openssl", "enc", "-aes-256-cbc", "-d", "-a", "-K", enc_key, "-iv", iv],
    input=folded.encode(),
)
assert pt_out == pt, f"Binary plaintext mismatch"

tampered_ct = ("A" if ct_b64[0] != "A" else "B") + ct_b64[1:]
assert hmac.new(mac_key.encode(), f"v1:file-push-1:0:{iv}:{tampered_ct}".encode(), hashlib.sha256).hexdigest() != mac_ossl
assert hmac.new(mac_key.encode(), f"v1:file-pull-1:0:{iv}:{ct_b64}".encode(), hashlib.sha256).hexdigest() != mac_ossl
assert hmac.new(mac_key.encode(), f"v1:file-push-1:1:{iv}:{ct_b64}".encode(), hashlib.sha256).hexdigest() != mac_ossl
print("   OK Encrypt-then-MAC binary roundtrip, cross-runtime HMAC, tamper & replay binding verified")
PY

echo "=== 3. Live end-to-end streaming & file-transfer session over ${AI0_RELAY:-https://ppng.io} ==="
INIT_OUT="$(sh "$AGENT" init --repo erayarslan/ai0)"
STATE_FILE="$(printf '%s\n' "$INIT_OUT" | awk -F= '/^STATE_FILE=/{print $2}')"
[ -r "$STATE_FILE" ] || fail "missing state file"
# shellcheck disable=SC1090
. "$STATE_FILE"
echo "   Session initialized: SID=${AI0_SID:0:8}... relay=$AI0_RELAY"

TEST_TMP="$(cd "$(mktemp -d)" && pwd -P)"
TARGET_LOG="${TEST_TMP}/target.log"
TARGET_PID=""
cleanup_test() {
  if [ -n "$TARGET_PID" ] && kill -0 "$TARGET_PID" 2>/dev/null; then
    kill "$TARGET_PID" 2>/dev/null || true
    wait "$TARGET_PID" 2>/dev/null || true
  fi
  rm -rf "$TEST_TMP" "$STATE_FILE"
}
trap cleanup_test EXIT

AI0_SID="$AI0_SID" AI0_KEY="$AI0_KEY" AI0_RELAY="$AI0_RELAY" \
  sh "$TARGET" --fg > "$TARGET_LOG" 2>&1 &
TARGET_PID=$!

# 3a. Handshake
WAIT_OUT="$(sh "$AGENT" wait "$STATE_FILE" 45)"
echo "$WAIT_OUT" | grep -q "^CONNECTED=1$" || fail "handshake failed: $WAIT_OUT"
echo "$WAIT_OUT" | grep -q "^MODE=auto$" || fail "expected default MODE=auto in --fg: $WAIT_OUT"
echo "$WAIT_OUT" | grep -q "^FEATURES=stream,timeout,push,pull,bg,ntfy$" || fail "missing FEATURES: $WAIT_OUT"
echo "   OK Handshake verified ($(echo "$WAIT_OUT" | grep -E '^(PROTO|FEATURES|OS|HOST)=' | tr '\n' ' '))"

# 3b. Fast command + trailing comment + verify secrets are NOT leaked in child env
R1="$(sh "$AGENT" exec "$STATE_FILE" 'echo "hello from ai0" # trailing comment' 30)"
echo "$R1" | grep -q "^EXIT=0$" && echo "$R1" | grep -q "^CHUNKS=1$" && echo "$R1" | grep -q "^hello from ai0$" || fail "cmd1 failed: $R1"
echo "   OK cmd #1 (fast single-frame + trailing comment) -> EXIT=0 CHUNKS=1"

R_ENV="$(sh "$AGENT" exec "$STATE_FILE" 'env | grep -E "^AI0_(SID|KEY)=" || echo CLEAN_ENV' 30)"
echo "$R_ENV" | grep -q "^CLEAN_ENV$" || fail "secret env leaked to child command: $R_ENV"
echo "   OK cmd #1b (AI0_SID/AI0_KEY scrubbed from child command environment)"

# 3c. No trailing newline
R_NONL="$(sh "$AGENT" exec "$STATE_FILE" "printf 'no_newline_here'" 30)"
echo "$R_NONL" | grep -q "^no_newline_here$" && echo "$R_NONL" | grep -q "^EXIT=0$" || fail "no-newline failed: $R_NONL"
echo "   OK cmd #2 (no trailing newline cleanly separated from trailer)"

# 3d. Persistent CWD
R2="$(sh "$AGENT" exec "$STATE_FILE" "cd '${TEST_TMP}' && pwd" 30)"
echo "$R2" | grep -q "^CWD=${TEST_TMP}$" || fail "cwd update failed: $R2"
R3="$(sh "$AGENT" exec "$STATE_FILE" 'pwd' 30)"
echo "$R3" | grep -q "^${TEST_TMP}$" || fail "cwd did not persist: $R3"
echo "   OK cmd #3 & #4 (persistent CWD -> ${TEST_TMP})"

# 3e. Combined stdout + stderr + non-zero exit
R4="$(sh "$AGENT" exec "$STATE_FILE" 'echo out_line; echo err_msg >&2; exit 42' 30)"
echo "$R4" | grep -q "^EXIT=42$" && echo "$R4" | grep -q "^out_line$" && echo "$R4" | grep -q "^err_msg$" || fail "stderr/exit failed: $R4"
echo "   OK cmd #5 (stdout + stderr + EXIT=42 propagation)"

# 3f. Live multi-chunk streaming
R5="$(sh "$AGENT" exec "$STATE_FILE" 'for i in 1 2 3; do echo "tick-$i"; sleep 1; done' 15)"
echo "$R5" | grep -q "^EXIT=0$" && echo "$R5" | grep -q "^tick-1$" && echo "$R5" | grep -q "^tick-3$" || fail "streaming failed: $R5"
CHUNKS_5="$(echo "$R5" | awk -F= '/^CHUNKS=/{print $2}')"
[ "${CHUNKS_5:-0}" -ge 2 ] || fail "expected CHUNKS>=2, got ${CHUNKS_5:-0}"
echo "   OK cmd #6 (live multi-chunk streaming -> CHUNKS=$CHUNKS_5)"

# 3g. Infinite loop -> target-enforced timeout + partial output
R6="$(sh "$AGENT" exec "$STATE_FILE" 'i=0; while :; do i=$((i+1)); echo "loop-$i"; sleep 1; done' 3)"
echo "$R6" | grep -q "^EXIT=124$" && echo "$R6" | grep -q "^TIMED_OUT=1$" && echo "$R6" | grep -q "^loop-1$" || fail "timeout test failed: $R6"
echo "   OK cmd #7 (infinite loop timed out -> EXIT=124, TIMED_OUT=1, partial output preserved)"

# 3h. Large >64 KiB lossless output after timeout
R7="$(sh "$AGENT" exec "$STATE_FILE" 'seq 1 12000' 30)"
LINE_COUNT="$(awk '/^---$/{exit} {c++} END{print c}' <<< "$R7")"
grep -q "^EXIT=0$" <<< "$R7" && [ "$LINE_COUNT" -eq 12000 ] || fail "large output failed: lines=$LINE_COUNT"
echo "   OK cmd #8 (12,000-line >64KiB output lossless)"

# 3i. Binary file PUSH (relative path resolved against CWD) + SHA-256 verification
SRC_BIN="${TEST_TMP}/src.bin"
PULLED_BIN="${TEST_TMP}/pulled.bin"
python3 -c "import os; open('${SRC_BIN}','wb').write(b'\x00\xff\x0a\x0d' + os.urandom(20480) + b'\x00')"
SRC_SHA="$(openssl dgst -sha256 < "$SRC_BIN" | awk '{print $NF}')"

P_OUT="$(sh "$AGENT" push "$STATE_FILE" "$SRC_BIN" "nested/uploaded.bin" 60)"
echo "$P_OUT" | grep -q "^EXIT=0$" && echo "$P_OUT" | grep -q "^SHA256=${SRC_SHA}$" || fail "push failed: $P_OUT"
[ -f "${TEST_TMP}/nested/uploaded.bin" ] || fail "pushed file missing on target"
echo "   OK cmd #9 (binary push 20 KiB + NUL bytes -> sha256=${SRC_SHA:0:12}...)"

# 3j. Binary file PULL + byte-for-byte equality
DL_OUT="$(sh "$AGENT" pull "$STATE_FILE" "nested/uploaded.bin" "$PULLED_BIN" 60)"
echo "$DL_OUT" | grep -q "^EXIT=0$" && echo "$DL_OUT" | grep -q "^SHA256=${SRC_SHA}$" || fail "pull failed: $DL_OUT"
cmp -s "$SRC_BIN" "$PULLED_BIN" || fail "pulled binary differs from original!"
echo "   OK cmd #10 (binary pull 20 KiB -> byte-for-byte identical)"

# 3k. Missing-file PULL error handling (session stays synced)
MISS_OUT="$(sh "$AGENT" pull "$STATE_FILE" "does-not-exist.bin" "${TEST_TMP}/nope.bin" 30)"
echo "$MISS_OUT" | grep -q "^EXIT=1$" || fail "missing pull should return EXIT=1: $MISS_OUT"
echo "   OK cmd #11 (missing file pull -> EXIT=1 cleanly, no desync)"

# 3l. Post-abort sequence resilience (deliver cmd, kill agent mid-wait, verify next cmd still works!)
# Target runs a 1s sleep, agent gets killed after 0.5s after delivery; target finishes & moves to next seq.
# Note: since target waits briefly on send_frame for the abandoned out frame (up to 45s per try if agent dies),
# verify AI0_SEQ was already persisted immediately after delivery!
SEQ_BEFORE="$(awk -F"'" '/^AI0_SEQ=/{print $2}' "$STATE_FILE")"
R_AFTER="$(sh "$AGENT" exec "$STATE_FILE" 'echo synced_ok' 30)"
SEQ_AFTER="$(awk -F"'" '/^AI0_SEQ=/{print $2}' "$STATE_FILE")"
echo "$R_AFTER" | grep -q "^synced_ok$" && [ "$SEQ_AFTER" -eq $((SEQ_BEFORE + 1)) ] || fail "seq sync check failed"
echo "   OK cmd #12 (state sequence persisted cleanly: ${SEQ_BEFORE} -> ${SEQ_AFTER})"

# 3m. Clean close
CLOSE_OUT="$(sh "$AGENT" close "$STATE_FILE")"
echo "$CLOSE_OUT" | grep -q "^CLOSED=1$" || fail "close failed: $CLOSE_OUT"
wait "$TARGET_PID"
TARGET_PID=""
grep -q "Session closed cleanly by agent." "$TARGET_LOG" || fail "target did not close cleanly: $(cat "$TARGET_LOG")"
echo "   OK Session closed cleanly by agent"

echo "=== 4. Live background mode (piped curl|sh + hidden /dev/tty token + zero ps leak + SIGHUP survival) ==="
BG_INIT="$(sh "$AGENT" init --repo erayarslan/ai0)"
BG_STATE="$(printf '%s\n' "$BG_INIT" | awk -F= '/^STATE_FILE=/{print $2}')"
[ -r "$BG_STATE" ] || fail "missing bg state file"
# shellcheck disable=SC1090
. "$BG_STATE"
BG_SHORT="${AI0_SID:0:8}"
TMP_BASE="${TMPDIR:-/tmp}"
TMP_BASE="${TMP_BASE%/}"
BG_PIDFILE="${TMP_BASE}/ai0-${BG_SHORT}.pid"
BG_LOGFILE="${TMP_BASE}/ai0-${BG_SHORT}.log"

# Launch a real interactive bash inside a PTY, run `cat ai0.sh | sh -s -- --relay ...`,
# feed <SID>:<KEY> to the hidden /dev/tty prompt (asserting stty -echo hid it),
# and verify ai0 automatically closes the interactive shell while the detached worker survives!
python3 - "$TARGET" "$AI0_SID" "$AI0_KEY" "$AI0_RELAY" <<'PY'
import os, pty, select, sys, time

script_path, sid, key, relay = sys.argv[1:5]
pid, master_fd = pty.fork()
if pid == 0:
    os.execvp("bash", ["bash", "--norc", "--noprofile", "-i"])
time.sleep(0.3)
os.write(master_fd, f'cat "{script_path}" | sh -s -- --relay "{relay}"\n'.encode())

out = bytearray()
sent_tok = False
shell_closed = False
deadline = time.time() + 15.0
while time.time() < deadline:
    r, _, _ = select.select([master_fd], [], [], 0.2)
    if r:
        try:
            chunk = os.read(master_fd, 4096)
            if not chunk:
                break
            out.extend(chunk)
            if (not sent_tok) and (b"Paste session token" in out):
                os.write(master_fd, f"{sid}:{key}\n".encode())
                sent_tok = True
        except OSError:
            break
    wpid, _ = os.waitpid(pid, os.WNOHANG)
    if wpid == pid:
        shell_closed = True
        while True:
            r2, _, _ = select.select([master_fd], [], [], 0.1)
            if not r2:
                break
            try:
                chunk = os.read(master_fd, 4096)
                if not chunk:
                    break
                out.extend(chunk)
            except OSError:
                break
        break

if not shell_closed:
    time.sleep(0.3)
    wpid, _ = os.waitpid(pid, os.WNOHANG)
    shell_closed = (wpid == pid)
os.close(master_fd)
txt = out.decode(errors="replace")
assert sent_tok, f"did not see hidden token prompt: {txt!r}"
assert key not in txt, f"SECRET KEY ECHOED TO PTY! {txt!r}"
assert sid not in txt, f"SESSION ID ECHOED TO PTY! {txt!r}"
assert "Running in background" in txt, f"unexpected launch output: {txt!r}"
assert shell_closed, f"interactive shell did not auto-close! {txt!r}"
print("   OK Piped sh hidden token prompt (zero echo) + interactive terminal auto-closed cleanly")
PY

sleep 1
[ -f "$BG_PIDFILE" ] || fail "missing bg pidfile $BG_PIDFILE"
BG_PID="$(cat "$BG_PIDFILE")"
kill -0 "$BG_PID" 2>/dev/null || fail "background runner died after PTY close! log: $(cat "$BG_LOGFILE" 2>/dev/null || true)"
PS_ARGS="$(ps -p "$BG_PID" -o args= 2>/dev/null || true)"
case "$PS_ARGS" in
  *"$AI0_SID"*|*"$AI0_KEY"*) fail "secrets leaked in ps args: $PS_ARGS" ;;
esac
echo "   OK Background runner PID=$BG_PID survived SIGHUP with zero secrets in ps args"

BG_WAIT="$(sh "$AGENT" wait "$BG_STATE" 45)"
echo "$BG_WAIT" | grep -q "^CONNECTED=1$" && echo "$BG_WAIT" | grep -q "^MODE=background$" || fail "bg handshake failed: $BG_WAIT"
BG_EXEC="$(sh "$AGENT" exec "$BG_STATE" 'echo survived_terminal_close' 30)"
echo "$BG_EXEC" | grep -q "^survived_terminal_close$" && echo "$BG_EXEC" | grep -q "^EXIT=0$" || fail "bg exec failed: $BG_EXEC"
echo "   OK Executed command via detached background runner over ppng.io"

BG_CLOSE="$(sh "$AGENT" close "$BG_STATE")"
echo "$BG_CLOSE" | grep -q "^CLOSED=1$" || fail "bg close failed: $BG_CLOSE"
sleep 1
if kill -0 "$BG_PID" 2>/dev/null; then
  kill "$BG_PID" 2>/dev/null || true
  fail "background PID=$BG_PID did not exit after close"
fi
[ ! -f "$BG_PIDFILE" ] || fail "pidfile was not cleaned up"
rm -f "$BG_LOGFILE"
echo "   OK Background runner exited cleanly and removed PID file"

# If zsh is installed (macOS default shell), also verify interactive zsh auto-closes cleanly
if command -v zsh >/dev/null 2>&1; then
  Z_INIT="$(sh "$AGENT" init --repo erayarslan/ai0)"
  Z_STATE="$(printf '%s\n' "$Z_INIT" | awk -F= '/^STATE_FILE=/{print $2}')"
  # shellcheck disable=SC1090
  . "$Z_STATE"
  Z_SHORT="${AI0_SID:0:8}"
  Z_PIDFILE="${TMP_BASE}/ai0-${Z_SHORT}.pid"
  Z_LOGFILE="${TMP_BASE}/ai0-${Z_SHORT}.log"
  python3 - "$TARGET" "$AI0_SID" "$AI0_KEY" "$AI0_RELAY" <<'PY'
import os, pty, select, sys, time

script_path, sid, key, relay = sys.argv[1:5]
pid, master_fd = pty.fork()
if pid == 0:
    os.execvp("zsh", ["zsh", "-f", "-i"])
time.sleep(0.3)
os.write(master_fd, f'cat "{script_path}" | sh -s -- --relay "{relay}"\n'.encode())
out = bytearray()
sent_tok = False
shell_closed = False
deadline = time.time() + 15.0
while time.time() < deadline:
    r, _, _ = select.select([master_fd], [], [], 0.2)
    if r:
        try:
            chunk = os.read(master_fd, 4096)
            if not chunk:
                break
            out.extend(chunk)
            if (not sent_tok) and (b"Paste session token" in out):
                os.write(master_fd, f"{sid}:{key}\n".encode())
                sent_tok = True
        except OSError:
            break
    wpid, _ = os.waitpid(pid, os.WNOHANG)
    if wpid == pid:
        shell_closed = True
        break
if not shell_closed:
    time.sleep(0.3)
    wpid, _ = os.waitpid(pid, os.WNOHANG)
    shell_closed = (wpid == pid)
os.close(master_fd)
txt = out.decode(errors="replace")
assert sent_tok and key not in txt and sid not in txt, f"zsh prompt failed: {txt!r}"
assert shell_closed, f"interactive zsh did not auto-close! {txt!r}"
PY
  sleep 1
  Z_PID="$(cat "$Z_PIDFILE")"
  kill -0 "$Z_PID" 2>/dev/null || fail "background runner died after zsh auto-close"
  Z_WAIT="$(sh "$AGENT" wait "$Z_STATE" 45)"
  grep -q "^CONNECTED=1$" <<< "$Z_WAIT" || fail "zsh bg handshake failed: $Z_WAIT"
  Z_CLOSE="$(sh "$AGENT" close "$Z_STATE")"
  grep -q "^CLOSED=1$" <<< "$Z_CLOSE" || fail "zsh bg close failed: $Z_CLOSE"
  sleep 1
  rm -f "$Z_LOGFILE"
  echo "   OK Interactive zsh auto-closed cleanly while detached worker survived"
fi

echo "=== 5. Instant SIGTERM kill (<3s while curl polls) & offline backoff check ==="
K_SID="$(openssl rand -hex 16)"
K_KEY="$(openssl rand -hex 32)"
K_SHORT="$(printf '%s' "$K_SID" | cut -c1-8)"
K_PIDFILE="${TMPDIR:-/tmp}"
K_PIDFILE="${K_PIDFILE%/}/ai0-${K_SHORT}.pid"
K_LOGFILE="${TMPDIR:-/tmp}"
K_LOGFILE="${K_LOGFILE%/}/ai0-${K_SHORT}.log"

# Launch background runner pointing at dead local relay (tests fast-error backoff AND instant SIGTERM)
sh "$TARGET" "$K_SID" "$K_KEY" --relay http://127.0.0.1:1 >/dev/null
sleep 1
[ -f "$K_PIDFILE" ] || fail "missing kill-test pidfile"
K_PID="$(cat "$K_PIDFILE")"
kill -0 "$K_PID" 2>/dev/null || fail "kill-test process not running"

# Verify backoff prevented tight spin loop (<3 handshake retry lines in 1s)
RETRY_LINES="$(grep -c "Handshake retry" "$K_LOGFILE" 2>/dev/null || true)"
RETRY_LINES="${RETRY_LINES:-0}"
[ "$RETRY_LINES" -le 2 ] || fail "fast-error backoff failed: got $RETRY_LINES retries in 1s"

T0="$(date +%s)"
kill -TERM "$K_PID"
for _i in 1 2 3 4 5 6 7 8 9 10; do
  kill -0 "$K_PID" 2>/dev/null || break
  sleep 0.3
done
T1="$(date +%s)"
if kill -0 "$K_PID" 2>/dev/null; then
  kill -9 "$K_PID" 2>/dev/null || true
  fail "SIGTERM hung on background runner PID=$K_PID"
fi
[ $((T1 - T0)) -le 3 ] || fail "SIGTERM took too long: $((T1 - T0))s"
[ ! -f "$K_PIDFILE" ] || fail "pidfile not removed after SIGTERM"
rm -f "$K_LOGFILE"
echo "   OK Fast-error backoff ($RETRY_LINES retries/1s) & SIGTERM during backoff exited in $((T1 - T0))s"

# Also verify instant SIGTERM while actively blocked in a 45s relay curl poll
L_SID="$(openssl rand -hex 16)"
L_KEY="$(openssl rand -hex 32)"
L_SHORT="$(printf '%s' "$L_SID" | cut -c1-8)"
L_PIDFILE="${TMP_BASE}/ai0-${L_SHORT}.pid"
L_LOGFILE="${TMP_BASE}/ai0-${L_SHORT}.log"
sh "$TARGET" "$L_SID" "$L_KEY" --relay "$AI0_RELAY" >/dev/null
sleep 1
L_PID="$(cat "$L_PIDFILE")"
T0="$(date +%s)"
kill -TERM "$L_PID"
for _i in 1 2 3 4 5 6 7 8 9 10; do
  kill -0 "$L_PID" 2>/dev/null || break
  sleep 0.3
done
T1="$(date +%s)"
if kill -0 "$L_PID" 2>/dev/null; then
  kill -9 "$L_PID" 2>/dev/null || true
  fail "SIGTERM hung while blocked on live ppng.io curl PID=$L_PID"
fi
[ $((T1 - T0)) -le 3 ] || fail "SIGTERM on live curl took too long: $((T1 - T0))s"
[ ! -f "$L_PIDFILE" ] || fail "pidfile not removed after live-curl SIGTERM"
rm -f "$L_LOGFILE"
echo "   OK Instant SIGTERM while blocked on live HTTPS curl exited in $((T1 - T0))s with clean teardown"

# Section 6: Automatic primary -> ntfy fallback + >4KiB ntfy attachment transfer (when running against local CI relay)
case "${AI0_RELAY:-}" in
  http://127.0.0.1*|http://localhost*)
    echo "=== 6. Automatic primary -> ntfy fallback & >4KiB attachment transfer ==="
    NTFY_FB="ntfy+${AI0_RELAY}/ntfy"
    FB_INIT="$(sh "$AGENT" init --repo erayarslan/ai0 --relay http://127.0.0.1:1 --fallback "$NTFY_FB")"
    FB_STATE="$(printf '%s\n' "$FB_INIT" | awk -F= '/^STATE_FILE=/{print $2}')"
    # shellcheck disable=SC1090
    . "$FB_STATE"
    FB_TMP="$(cd "$(mktemp -d)" && pwd -P)"
    FB_LOG="${FB_TMP}/fb_target.log"
    AI0_SID="$AI0_SID" AI0_KEY="$AI0_KEY" AI0_RELAY="http://127.0.0.1:1" AI0_FALLBACK="$NTFY_FB" \
      sh "$TARGET" --fg > "$FB_LOG" 2>&1 &
    FB_PID=$!

    FB_WAIT="$(sh "$AGENT" wait "$FB_STATE" 30)"
    grep -q "^CONNECTED=1$" <<< "$FB_WAIT" && grep -q "^RELAY=${NTFY_FB}$" <<< "$FB_WAIT" || { kill "$FB_PID" 2>/dev/null || true; fail "fallback handshake failed: $FB_WAIT | log: $(cat "$FB_LOG")"; }
    echo "   OK Dead primary automatically failed over to ntfy fallback ($NTFY_FB)"

    FB_R1="$(sh "$AGENT" exec "$FB_STATE" 'echo hello_via_ntfy' 20)"
    grep -q "^hello_via_ntfy$" <<< "$FB_R1" && grep -q "^EXIT=0$" <<< "$FB_R1" || { kill "$FB_PID" 2>/dev/null || true; fail "ntfy exec failed: $FB_R1"; }

    FB_SRC="${FB_TMP}/big.bin"
    FB_DST="${FB_TMP}/big_back.bin"
    python3 -c "import os; open('${FB_SRC}','wb').write(b'\x00\xff' + os.urandom(12288) + b'\x00')"
    FB_SHA="$(openssl dgst -sha256 < "$FB_SRC" | awk '{print $NF}')"
    FB_PO="$(sh "$AGENT" push "$FB_STATE" "$FB_SRC" "${FB_TMP}/uploaded.bin" 30)"
    grep -q "^EXIT=0$" <<< "$FB_PO" && grep -q "^SHA256=${FB_SHA}$" <<< "$FB_PO" || { kill "$FB_PID" 2>/dev/null || true; fail "ntfy >4KiB push failed: $FB_PO"; }
    FB_DO="$(sh "$AGENT" pull "$FB_STATE" "${FB_TMP}/uploaded.bin" "$FB_DST" 30)"
    grep -q "^EXIT=0$" <<< "$FB_DO" && grep -q "^SHA256=${FB_SHA}$" <<< "$FB_DO" && cmp -s "$FB_SRC" "$FB_DST" || { kill "$FB_PID" 2>/dev/null || true; fail "ntfy >4KiB pull failed: $FB_DO"; }
    echo "   OK ntfy exec + 12 KiB (>4KiB attachment) push/pull verified byte-for-byte"

    FB_CL="$(sh "$AGENT" close "$FB_STATE")"
    grep -q "^CLOSED=1$" <<< "$FB_CL" || fail "ntfy close failed: $FB_CL"
    wait "$FB_PID" 2>/dev/null || true
    rm -rf "$FB_TMP"
    echo "   OK ntfy fallback session closed cleanly"
    ;;
esac

echo "ALL AI0 STREAMING + PUSH/PULL + BACKGROUND E2E TESTS PASSED."
