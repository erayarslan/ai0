#!/usr/bin/env bash
# Windows E2E test suite (designed to run under Git Bash on Windows / GitHub Actions windows-latest).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AGENT="$ROOT/skills/ai0/scripts/ai0-agent.sh"
AGENT_PS1_WIN="$(cygpath -w "$ROOT/skills/ai0/scripts/ai0-agent.ps1")"
PS1_WIN="$(cygpath -w "$ROOT/ai0.ps1")"
RELAY="${AI0_RELAY:-https://ppng.io}"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

strip_cr() { tr -d '\r'; }

echo "=== 1. Pure 7-bit ASCII & Windows PowerShell 5.1 AST syntax check ==="
python - "$ROOT/ai0.ps1" "$ROOT/skills/ai0/scripts/ai0-agent.ps1" <<'PY'
import sys
for p in sys.argv[1:]:
    b = open(p, "rb").read()
    bad = [i for i, x in enumerate(b) if x >= 128]
    assert not bad, f"Non-ASCII bytes in {p} at {bad[:10]}"
    print(f"   OK {p.split('/')[-1]} pure 7-bit ASCII ({len(b)} bytes)")
PY

powershell.exe -NoProfile -Command "foreach (\$f in @('$PS1_WIN', '$AGENT_PS1_WIN')) { \$errs = \$null; [void][System.Management.Automation.Language.Parser]::ParseFile(\$f, [ref]\$null, [ref]\$errs); if (\$errs.Count -gt 0) { \$errs | ForEach-Object { Write-Error \$_ }; exit 1 } }"
echo "   OK Windows PowerShell AST parse clean for ai0.ps1 and ai0-agent.ps1"

BAD_OUT="$(printf 'https://example.com/not-a-token\n' | powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create((Get-Content -Raw '$PS1_WIN'))) -Relay '$RELAY'; Write-Host 'HOST_SURVIVED_BAD_TOKEN'" 2>&1 | strip_cr || true)"
grep -q "HOST_SURVIVED_BAD_TOKEN" <<< "$BAD_OUT" || fail "bad token should not close host or spawn worker: $BAD_OUT"
echo "   OK Malformed token rejected without closing terminal or spawning worker"

echo "=== 2. Live Windows E2E session (default CIM background mode) over ${RELAY} ==="
INIT_OUT="$(AI0_RELAY="$RELAY" sh "$AGENT" init --repo erayarslan/ai0)"
STATE_FILE="$(printf '%s\n' "$INIT_OUT" | awk -F= '/^STATE_FILE=/{print $2}')"
[ -r "$STATE_FILE" ] || fail "missing state file"
# shellcheck disable=SC1090
. "$STATE_FILE"
SHORT="${AI0_SID:0:8}"
echo "   Session initialized: SID=${SHORT}... relay=$AI0_RELAY"

TEST_TMP="$(mktemp -d)"
BG_PID=""
cleanup() {
  if [ -n "$BG_PID" ]; then
    powershell.exe -NoProfile -Command "Stop-Process -Id $BG_PID -Force -ErrorAction SilentlyContinue" >/dev/null 2>&1 || true
  fi
  powershell.exe -NoProfile -Command "Remove-Item -Recurse -Force -ErrorAction SilentlyContinue (Join-Path \$HOME 'ai0-ci-${SHORT}.bin'), (Join-Path ([IO.Path]::GetTempPath()) 'ai0-${SHORT}.log')" >/dev/null 2>&1 || true
  rm -rf "$TEST_TMP" "$STATE_FILE"
}
trap cleanup EXIT

# Launch with NO secrets on the command line (token passed via stdin, matching hidden prompt path)
# Also verify ai0.ps1 force-closes the calling PowerShell host (marker line after invocation must NOT run)
LAUNCH_OUT="$(printf '%s:%s\n' "$AI0_SID" "$AI0_KEY" | powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create((Get-Content -Raw '$PS1_WIN'))) -Relay '$AI0_RELAY'; Write-Host 'HOST_STAYED_OPEN'" 2>&1 | strip_cr)"
echo "$LAUNCH_OUT" | sed 's/^/   | /'
if grep -q "HOST_STAYED_OPEN" <<< "$LAUNCH_OUT"; then
  fail "PowerShell host did not auto-close in default background mode"
fi
BG_PID="$(printf '%s\n' "$LAUNCH_OUT" | sed -n 's/.*PID=\([0-9][0-9]*\).*/\1/p' | head -n 1)"
[ -n "$BG_PID" ] || fail "failed to extract Windows background PID"
WIN_CMDLINE="$(powershell.exe -NoProfile -Command "(Get-CimInstance Win32_Process -Filter 'ProcessId = $BG_PID').CommandLine" 2>/dev/null | strip_cr || true)"
case "$WIN_CMDLINE" in
  *"$AI0_SID"*|*"$AI0_KEY"*) fail "secrets leaked in Windows process CommandLine: $WIN_CMDLINE" ;;
esac
echo "   OK Windows host auto-closed and background PID=$BG_PID has zero secrets in Win32_Process.CommandLine"

WAIT_OUT="$(sh "$AGENT" wait "$STATE_FILE" 60 | strip_cr)"
grep -q "^CONNECTED=1$" <<< "$WAIT_OUT" || fail "handshake failed: $WAIT_OUT"
grep -q "^OS=Windows$" <<< "$WAIT_OUT" || fail "expected OS=Windows: $WAIT_OUT"
grep -q "^MODE=background$" <<< "$WAIT_OUT" || fail "expected MODE=background: $WAIT_OUT"
grep -q "^SHELL=powershell$" <<< "$WAIT_OUT" || fail "expected SHELL=powershell: $WAIT_OUT"
echo "   OK Handshake verified (OS=Windows MODE=background SHELL=powershell PID=$BG_PID)"

R1="$(sh "$AGENT" exec "$STATE_FILE" 'Write-Output "hello from windows ci"' 30 | strip_cr)"
grep -q "^hello from windows ci$" <<< "$R1" && grep -q "^EXIT=0$" <<< "$R1" || fail "cmd1 failed: $R1"
echo "   OK [1] exec output + EXIT=0"

R2="$(sh "$AGENT" exec "$STATE_FILE" '$null = 1 + 1' 30 | strip_cr)"
grep -q "^EXIT=0$" <<< "$R2" || fail "empty output failed: $R2"
echo "   OK [2] empty-output command -> EXIT=0"

R3="$(sh "$AGENT" exec "$STATE_FILE" '$v = Get-ChildItem Env:AI0_* -ErrorAction SilentlyContinue; if ($v) { $v } else { "CLEAN_ENV" }' 30 | strip_cr)"
grep -q "^CLEAN_ENV$" <<< "$R3" || fail "secret env leaked: $R3"
echo "   OK [3] AI0_SID/AI0_KEY scrubbed from child command env"

R4="$(sh "$AGENT" exec "$STATE_FILE" 'Set-Location $env:TEMP; (Get-Location).Path' 30 | strip_cr)"
grep -q "^EXIT=0$" <<< "$R4" || fail "cwd set failed: $R4"
R5="$(sh "$AGENT" exec "$STATE_FILE" '(Get-Location).Path' 30 | strip_cr)"
grep -iq "Temp" <<< "$R5" || fail "cwd did not persist: $R5"
echo "   OK [4] persistent CWD verified"

R6="$(sh "$AGENT" exec "$STATE_FILE" 'cmd /c "echo win_out & echo win_err >&2 & exit 7"' 30 | strip_cr)"
grep -q "^EXIT=7$" <<< "$R6" && grep -q "win_out" <<< "$R6" && grep -q "win_err" <<< "$R6" || fail "stderr/exit failed: $R6"
echo "   OK [5] stdout + stderr + EXIT=7"

R7="$(sh "$AGENT" exec "$STATE_FILE" '1..3 | ForEach-Object { Write-Output "wtick-$_"; [Console]::Out.Flush(); Start-Sleep -Seconds 2 }' 30 | strip_cr)"
CH7="$(echo "$R7" | awk -F= '/^CHUNKS=/{print $2}')"
grep -q "^EXIT=0$" <<< "$R7" && grep -q "^wtick-1$" <<< "$R7" && grep -q "^wtick-3$" <<< "$R7" && [ "${CH7:-0}" -ge 2 ] || fail "streaming failed: $R7"
echo "   OK [6] live multi-chunk NTFS streaming (CHUNKS=$CH7)"

R8="$(sh "$AGENT" exec "$STATE_FILE" 'cmd /c "for /L %i in (1,1,30) do @(echo wloop-%i & ping -n 2 127.0.0.1 >nul)"' 4 | strip_cr)"
grep -q "^EXIT=124$" <<< "$R8" && grep -q "^TIMED_OUT=1$" <<< "$R8" && grep -q "wloop-1" <<< "$R8" || fail "timeout failed: $R8"
echo "   OK [7] timeout + grandchild tree kill -> EXIT=124 TIMED_OUT=1"

SRC_BIN="${TEST_TMP}/win_src.bin"
PULLED_BIN="${TEST_TMP}/win_pulled.bin"
python - "$SRC_BIN" <<'PY'
import os, sys
open(sys.argv[1], "wb").write(b"\x00\xff\x0a\x0d" + os.urandom(20480) + b"\x00")
PY
SRC_SHA="$(openssl dgst -sha256 < "$SRC_BIN" | awk '{print $NF}')"
# shellcheck disable=SC2088
P_OUT="$(sh "$AGENT" push "$STATE_FILE" "$SRC_BIN" "~/ai0-ci-${SHORT}.bin" 90 | strip_cr)"
grep -q "^EXIT=0$" <<< "$P_OUT" && grep -q "^SHA256=${SRC_SHA}$" <<< "$P_OUT" || fail "push failed: $P_OUT"
# shellcheck disable=SC2088
DL_OUT="$(sh "$AGENT" pull "$STATE_FILE" "~/ai0-ci-${SHORT}.bin" "$PULLED_BIN" 90 | strip_cr)"
grep -q "^EXIT=0$" <<< "$DL_OUT" && grep -q "^SHA256=${SRC_SHA}$" <<< "$DL_OUT" || fail "pull failed: $DL_OUT"
cmp -s "$SRC_BIN" "$PULLED_BIN" || fail "pulled binary differs from original"
echo "   OK [8] tilde binary push & pull roundtrip (20 KiB + NUL bytes, sha256=${SRC_SHA:0:12}...)"

R9="$(sh "$AGENT" exec "$STATE_FILE" "if (Get-Process -Name ping -ErrorAction SilentlyContinue) { 'LEAKED_PING' } else { 'NO_LEAK' }" 30 | strip_cr)"
grep -q "^NO_LEAK$" <<< "$R9" || fail "ping grandchild leaked: $R9"
echo "   OK [9] zero leaked grandchild processes"

CLOSE_OUT="$(sh "$AGENT" close "$STATE_FILE" | strip_cr)"
grep -q "^CLOSED=1$" <<< "$CLOSE_OUT" || fail "close failed: $CLOSE_OUT"
sleep 3
VERIFY="$(powershell.exe -NoProfile -Command "\$p = Get-Process -Id $BG_PID -ErrorAction SilentlyContinue; \$pidf = Test-Path (Join-Path ([IO.Path]::GetTempPath()) 'ai0-${SHORT}.pid'); \$scr = Test-Path (Join-Path ([IO.Path]::GetTempPath()) 'ai0-${SHORT}.ps1'); Write-Output ('ALIVE=' + ([bool]\$p) + ' PIDF=' + \$pidf + ' SCR=' + \$scr)" | strip_cr)"
echo "   Post-close check: $VERIFY"
grep -q "ALIVE=False PIDF=False SCR=False" <<< "$VERIFY" || fail "post-close cleanup failed: $VERIFY"
BG_PID=""
echo "   OK [10] clean close exited PID and removed .pid & .ps1"

case "$RELAY" in
  http://127.0.0.1*|http://localhost*)
    echo "=== 3. Windows automatic primary -> ntfy fallback & >4KiB attachment transfer ==="
    NTFY_FB="ntfy+${RELAY}/ntfy"
    FB_INIT="$(sh "$AGENT" init --repo erayarslan/ai0 --relay http://127.0.0.1:1 --fallback "$NTFY_FB")"
    FB_STATE="$(printf '%s\n' "$FB_INIT" | awk -F= '/^STATE_FILE=/{print $2}')"
    # shellcheck disable=SC1090
    . "$FB_STATE"
    FB_SHORT="${AI0_SID:0:8}"
    FB_LAUNCH="$(printf '%s:%s\n' "$AI0_SID" "$AI0_KEY" | powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create((Get-Content -Raw '$PS1_WIN'))) -Relay 'http://127.0.0.1:1' -Fallback '$NTFY_FB'" 2>&1 | strip_cr)"
    FB_PID="$(printf '%s\n' "$FB_LAUNCH" | sed -n 's/.*PID=\([0-9][0-9]*\).*/\1/p' | head -n 1)"
    [ -n "$FB_PID" ] || fail "failed to launch Windows fallback worker: $FB_LAUNCH"
    BG_PID="$FB_PID"

    FB_WAIT="$(sh "$AGENT" wait "$FB_STATE" 45 | strip_cr)"
    grep -q "^CONNECTED=1$" <<< "$FB_WAIT" && grep -q "^RELAY=${NTFY_FB}$" <<< "$FB_WAIT" || fail "Windows ntfy fallback handshake failed: $FB_WAIT"
    echo "   OK Windows dead primary failed over to ntfy ($NTFY_FB)"

    FB_R1="$(sh "$AGENT" exec "$FB_STATE" 'Write-Output "win_ntfy_ok"' 30 | strip_cr)"
    grep -q "^win_ntfy_ok$" <<< "$FB_R1" && grep -q "^EXIT=0$" <<< "$FB_R1" || fail "Windows ntfy exec failed: $FB_R1"

    FB_SRC="${TEST_TMP}/win_ntfy.bin"
    FB_DST="${TEST_TMP}/win_ntfy_back.bin"
    python - "$FB_SRC" <<'PY'
import os, sys
open(sys.argv[1], "wb").write(b"\x00\xff" + os.urandom(12288) + b"\x00")
PY
    FB_SHA="$(openssl dgst -sha256 < "$FB_SRC" | awk '{print $NF}')"
    # shellcheck disable=SC2088
    FB_PO="$(sh "$AGENT" push "$FB_STATE" "$FB_SRC" "~/ai0-ntfy-${FB_SHORT}.bin" 45 | strip_cr)"
    grep -q "^EXIT=0$" <<< "$FB_PO" && grep -q "^SHA256=${FB_SHA}$" <<< "$FB_PO" || fail "Windows ntfy push failed: $FB_PO"
    # shellcheck disable=SC2088
    FB_DO="$(sh "$AGENT" pull "$FB_STATE" "~/ai0-ntfy-${FB_SHORT}.bin" "$FB_DST" 45 | strip_cr)"
    grep -q "^EXIT=0$" <<< "$FB_DO" && grep -q "^SHA256=${FB_SHA}$" <<< "$FB_DO" && cmp -s "$FB_SRC" "$FB_DST" || fail "Windows ntfy pull failed: $FB_DO"
    powershell.exe -NoProfile -Command "Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path \$HOME 'ai0-ntfy-${FB_SHORT}.bin')" >/dev/null 2>&1 || true
    echo "   OK Windows ntfy exec + 12 KiB (>4KiB attachment) push/pull verified"

    FB_CL="$(sh "$AGENT" close "$FB_STATE" | strip_cr)"
    grep -q "^CLOSED=1$" <<< "$FB_CL" || fail "Windows ntfy close failed: $FB_CL"
    sleep 3
    BG_PID=""
    powershell.exe -NoProfile -Command "Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path ([IO.Path]::GetTempPath()) 'ai0-${FB_SHORT}.log')" >/dev/null 2>&1 || true
    echo "   OK Windows ntfy fallback closed cleanly"

    echo "=== 4. Pure Native Windows E2E (ai0-agent.ps1 <-> ai0.ps1, zero sh/curl/openssl) ==="
    PS_AGENT() { powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$AGENT_PS1_WIN" "$@"; }
    NA_INIT="$(PS_AGENT init --repo erayarslan/ai0 --relay http://127.0.0.1:1 --fallback "$NTFY_FB" | strip_cr)"
    NA_STATE="$(printf '%s\n' "$NA_INIT" | awk -F= '/^STATE_FILE=/{print $2}')"
    NA_TOKEN="$(printf '%s\n' "$NA_INIT" | awk -F= '/^TOKEN=/{print $2}')"
    NA_SHORT="${NA_TOKEN:0:8}"
    [ -n "$NA_STATE" ] && [ -n "$NA_TOKEN" ] || fail "ai0-agent.ps1 init failed: $NA_INIT"

    NA_LAUNCH="$(printf '%s\n' "$NA_TOKEN" | powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create((Get-Content -Raw '$PS1_WIN'))) -Relay 'http://127.0.0.1:1' -Fallback '$NTFY_FB'" 2>&1 | strip_cr)"
    NA_PID="$(printf '%s\n' "$NA_LAUNCH" | sed -n 's/.*PID=\([0-9][0-9]*\).*/\1/p' | head -n 1)"
    [ -n "$NA_PID" ] || fail "failed to launch target for ai0-agent.ps1: $NA_LAUNCH"
    BG_PID="$NA_PID"

    NA_WAIT="$(PS_AGENT wait "$NA_STATE" 45 | strip_cr)"
    grep -q "^CONNECTED=1$" <<< "$NA_WAIT" && grep -q "^RELAY=${NTFY_FB}$" <<< "$NA_WAIT" || fail "ai0-agent.ps1 wait/failover failed: $NA_WAIT"
    echo "   OK ai0-agent.ps1 init + parallel wait race caught ntfy failover"

    NA_R1="$(PS_AGENT exec "$NA_STATE" 'Write-Output "pure_ps_agent_ok"' 30 | strip_cr)"
    grep -q "^pure_ps_agent_ok$" <<< "$NA_R1" && grep -q "^EXIT=0$" <<< "$NA_R1" || fail "ai0-agent.ps1 exec failed: $NA_R1"
    echo "   OK ai0-agent.ps1 exec verified"

    NA_SRC="$(cygpath -w "${TEST_TMP}/na_src.bin")"
    NA_DST_POSIX="${TEST_TMP}/na_dst.bin"
    NA_DST="$(cygpath -w "$NA_DST_POSIX")"
    python - "${TEST_TMP}/na_src.bin" <<'PY'
import os, sys
open(sys.argv[1], "wb").write(b"\x00\xff\x0a" + os.urandom(12288) + b"\x00")
PY
    NA_SHA="$(openssl dgst -sha256 < "${TEST_TMP}/na_src.bin" | awk '{print $NF}')"
    # shellcheck disable=SC2088
    NA_PO="$(PS_AGENT push "$NA_STATE" "$NA_SRC" "~/ai0-na-${NA_SHORT}.bin" 45 | strip_cr)"
    grep -q "^EXIT=0$" <<< "$NA_PO" && grep -q "^SHA256=${NA_SHA}$" <<< "$NA_PO" || fail "ai0-agent.ps1 push failed: $NA_PO"
    # shellcheck disable=SC2088
    NA_DO="$(PS_AGENT pull "$NA_STATE" "~/ai0-na-${NA_SHORT}.bin" "$NA_DST" 45 | strip_cr)"
    grep -q "^EXIT=0$" <<< "$NA_DO" && grep -q "^SHA256=${NA_SHA}$" <<< "$NA_DO" && cmp -s "${TEST_TMP}/na_src.bin" "$NA_DST_POSIX" || fail "ai0-agent.ps1 pull failed: $NA_DO"
    powershell.exe -NoProfile -Command "Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path \$HOME 'ai0-na-${NA_SHORT}.bin')" >/dev/null 2>&1 || true
    echo "   OK ai0-agent.ps1 12 KiB (>4KiB attachment) binary push & pull byte-for-byte identical"

    NA_CL="$(PS_AGENT close "$NA_STATE" | strip_cr)"
    grep -q "^CLOSED=1$" <<< "$NA_CL" || fail "ai0-agent.ps1 close failed: $NA_CL"
    sleep 3
    BG_PID=""
    powershell.exe -NoProfile -Command "Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path ([IO.Path]::GetTempPath()) 'ai0-${NA_SHORT}.log')" >/dev/null 2>&1 || true
    echo "   OK ai0-agent.ps1 close exited cleanly"
    ;;
esac

echo "=== 5. In-memory ScriptBlock foreground mode (-Fg) without \$script: scope errors ==="
FG_INIT="$(AI0_RELAY="$RELAY" sh "$AGENT" init --repo erayarslan/ai0)"
FG_STATE="$(printf '%s\n' "$FG_INIT" | awk -F= '/^STATE_FILE=/{print $2}')"
FG_TOK="$(printf '%s\n' "$FG_INIT" | awk -F= '/^TOKEN=/{print $2}')"
FG_LOG="${TEST_TMP}/fg_win.log"
printf '%s\n' "$FG_TOK" | powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create((Get-Content -Raw '$PS1_WIN'))) -Fg -Relay '$RELAY'" >"$FG_LOG" 2>&1 &
FG_PROC=$!
FG_WAIT="$(sh "$AGENT" wait "$FG_STATE" 45 | strip_cr)"
grep -q "^CONNECTED=1$" <<< "$FG_WAIT" && grep -q "^MODE=auto$" <<< "$FG_WAIT" || { cat "$FG_LOG" >&2; kill "$FG_PROC" 2>/dev/null || true; fail "Windows -Fg ScriptBlock handshake failed: $FG_WAIT"; }
FG_R1="$(sh "$AGENT" exec "$FG_STATE" 'Write-Output "fg_scriptblock_ok"' 30 | strip_cr)"
grep -q "^fg_scriptblock_ok$" <<< "$FG_R1" && grep -q "^EXIT=0$" <<< "$FG_R1" || { cat "$FG_LOG" >&2; kill "$FG_PROC" 2>/dev/null || true; fail "Windows -Fg ScriptBlock exec failed: $FG_R1"; }
FG_CL="$(sh "$AGENT" close "$FG_STATE" | strip_cr)"
grep -q "^CLOSED=1$" <<< "$FG_CL" || { kill "$FG_PROC" 2>/dev/null || true; fail "Windows -Fg ScriptBlock close failed: $FG_CL"; }
wait "$FG_PROC" 2>/dev/null || true
echo "   OK In-memory ScriptBlock -Fg mode verified (zero \$script: scope errors)"

echo "ALL WINDOWS AI0 E2E TESTS PASSED."
