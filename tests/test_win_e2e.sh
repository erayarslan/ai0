#!/usr/bin/env bash
# Windows E2E test suite (designed to run under Git Bash on Windows / GitHub Actions windows-latest).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AGENT="$ROOT/skills/ai0/scripts/ai0-agent.sh"
PS1_WIN="$(cygpath -w "$ROOT/ai0.ps1")"
RELAY="${AI0_RELAY:-https://ppng.io}"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

strip_cr() { tr -d '\r'; }

echo "=== 1. Pure 7-bit ASCII & Windows PowerShell 5.1 AST syntax check ==="
python - "$ROOT/ai0.ps1" <<'PY'
import sys
b = open(sys.argv[1], "rb").read()
bad = [i for i, x in enumerate(b) if x >= 128]
assert not bad, f"Non-ASCII bytes in ai0.ps1 at {bad[:10]}"
print(f"   OK ai0.ps1 pure 7-bit ASCII ({len(b)} bytes)")
PY

powershell.exe -NoProfile -Command "\$errs = \$null; [void][System.Management.Automation.Language.Parser]::ParseFile('$PS1_WIN', [ref]\$null, [ref]\$errs); if (\$errs.Count -gt 0) { \$errs | ForEach-Object { Write-Error \$_ }; exit 1 }"
echo "   OK Windows PowerShell AST parse clean"

BAD_OUT="$(printf 'https://example.com/not-a-token\n' | powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create((Get-Content -Raw '$PS1_WIN'))) -Relay '$RELAY'; Write-Host 'HOST_SURVIVED_BAD_TOKEN'" 2>&1 | strip_cr || true)"
printf '%s\n' "$BAD_OUT" | grep -q "HOST_SURVIVED_BAD_TOKEN" || fail "bad token should not close host or spawn worker: $BAD_OUT"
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
if printf '%s\n' "$LAUNCH_OUT" | grep -q "HOST_STAYED_OPEN"; then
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
echo "$WAIT_OUT" | grep -q "^CONNECTED=1$" || fail "handshake failed: $WAIT_OUT"
echo "$WAIT_OUT" | grep -q "^OS=Windows$" || fail "expected OS=Windows: $WAIT_OUT"
echo "$WAIT_OUT" | grep -q "^MODE=background$" || fail "expected MODE=background: $WAIT_OUT"
echo "$WAIT_OUT" | grep -q "^SHELL=powershell$" || fail "expected SHELL=powershell: $WAIT_OUT"
echo "   OK Handshake verified (OS=Windows MODE=background SHELL=powershell PID=$BG_PID)"

R1="$(sh "$AGENT" exec "$STATE_FILE" 'Write-Output "hello from windows ci"' 30 | strip_cr)"
echo "$R1" | grep -q "^hello from windows ci$" && echo "$R1" | grep -q "^EXIT=0$" || fail "cmd1 failed: $R1"
echo "   OK [1] exec output + EXIT=0"

R2="$(sh "$AGENT" exec "$STATE_FILE" '$null = 1 + 1' 30 | strip_cr)"
echo "$R2" | grep -q "^EXIT=0$" || fail "empty output failed: $R2"
echo "   OK [2] empty-output command -> EXIT=0"

R3="$(sh "$AGENT" exec "$STATE_FILE" '$v = Get-ChildItem Env:AI0_* -ErrorAction SilentlyContinue; if ($v) { $v } else { "CLEAN_ENV" }' 30 | strip_cr)"
echo "$R3" | grep -q "^CLEAN_ENV$" || fail "secret env leaked: $R3"
echo "   OK [3] AI0_SID/AI0_KEY scrubbed from child command env"

R4="$(sh "$AGENT" exec "$STATE_FILE" 'Set-Location $env:TEMP; (Get-Location).Path' 30 | strip_cr)"
echo "$R4" | grep -q "^EXIT=0$" || fail "cwd set failed: $R4"
R5="$(sh "$AGENT" exec "$STATE_FILE" '(Get-Location).Path' 30 | strip_cr)"
echo "$R5" | grep -iq "Temp" || fail "cwd did not persist: $R5"
echo "   OK [4] persistent CWD verified"

R6="$(sh "$AGENT" exec "$STATE_FILE" 'cmd /c "echo win_out & echo win_err >&2 & exit 7"' 30 | strip_cr)"
echo "$R6" | grep -q "^EXIT=7$" && echo "$R6" | grep -q "win_out" && echo "$R6" | grep -q "win_err" || fail "stderr/exit failed: $R6"
echo "   OK [5] stdout + stderr + EXIT=7"

R7="$(sh "$AGENT" exec "$STATE_FILE" '1..3 | ForEach-Object { Write-Output "wtick-$_"; [Console]::Out.Flush(); Start-Sleep -Seconds 2 }' 30 | strip_cr)"
CH7="$(echo "$R7" | awk -F= '/^CHUNKS=/{print $2}')"
echo "$R7" | grep -q "^EXIT=0$" && echo "$R7" | grep -q "^wtick-1$" && echo "$R7" | grep -q "^wtick-3$" && [ "${CH7:-0}" -ge 2 ] || fail "streaming failed: $R7"
echo "   OK [6] live multi-chunk NTFS streaming (CHUNKS=$CH7)"

R8="$(sh "$AGENT" exec "$STATE_FILE" 'cmd /c "for /L %i in (1,1,30) do @(echo wloop-%i & ping -n 2 127.0.0.1 >nul)"' 4 | strip_cr)"
echo "$R8" | grep -q "^EXIT=124$" && echo "$R8" | grep -q "^TIMED_OUT=1$" && echo "$R8" | grep -q "wloop-1" || fail "timeout failed: $R8"
echo "   OK [7] timeout + grandchild tree kill -> EXIT=124 TIMED_OUT=1"

SRC_BIN="${TEST_TMP}/win_src.bin"
PULLED_BIN="${TEST_TMP}/win_pulled.bin"
python - "$SRC_BIN" <<'PY'
import os, sys
open(sys.argv[1], "wb").write(b"\x00\xff\x0a\x0d" + os.urandom(20480) + b"\x00")
PY
SRC_SHA="$(openssl dgst -sha256 < "$SRC_BIN" | awk '{print $NF}')"
P_OUT="$(sh "$AGENT" push "$STATE_FILE" "$SRC_BIN" "~/ai0-ci-${SHORT}.bin" 90 | strip_cr)"
echo "$P_OUT" | grep -q "^EXIT=0$" && echo "$P_OUT" | grep -q "^SHA256=${SRC_SHA}$" || fail "push failed: $P_OUT"
DL_OUT="$(sh "$AGENT" pull "$STATE_FILE" "~/ai0-ci-${SHORT}.bin" "$PULLED_BIN" 90 | strip_cr)"
echo "$DL_OUT" | grep -q "^EXIT=0$" && echo "$DL_OUT" | grep -q "^SHA256=${SRC_SHA}$" || fail "pull failed: $DL_OUT"
cmp -s "$SRC_BIN" "$PULLED_BIN" || fail "pulled binary differs from original"
echo "   OK [8] tilde binary push & pull roundtrip (20 KiB + NUL bytes, sha256=${SRC_SHA:0:12}...)"

R9="$(sh "$AGENT" exec "$STATE_FILE" "if (Get-Process -Name ping -ErrorAction SilentlyContinue) { 'LEAKED_PING' } else { 'NO_LEAK' }" 30 | strip_cr)"
echo "$R9" | grep -q "^NO_LEAK$" || fail "ping grandchild leaked: $R9"
echo "   OK [9] zero leaked grandchild processes"

CLOSE_OUT="$(sh "$AGENT" close "$STATE_FILE" | strip_cr)"
echo "$CLOSE_OUT" | grep -q "^CLOSED=1$" || fail "close failed: $CLOSE_OUT"
sleep 3
VERIFY="$(powershell.exe -NoProfile -Command "\$p = Get-Process -Id $BG_PID -ErrorAction SilentlyContinue; \$pidf = Test-Path (Join-Path ([IO.Path]::GetTempPath()) 'ai0-${SHORT}.pid'); \$scr = Test-Path (Join-Path ([IO.Path]::GetTempPath()) 'ai0-${SHORT}.ps1'); Write-Output ('ALIVE=' + ([bool]\$p) + ' PIDF=' + \$pidf + ' SCR=' + \$scr)" | strip_cr)"
echo "   Post-close check: $VERIFY"
echo "$VERIFY" | grep -q "ALIVE=False PIDF=False SCR=False" || fail "post-close cleanup failed: $VERIFY"
BG_PID=""
echo "   OK [10] clean close exited PID and removed .pid & .ps1"

echo "ALL WINDOWS AI0 E2E TESTS PASSED."
