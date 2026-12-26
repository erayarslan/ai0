#!/bin/sh
# ai0.sh — Zero-binary, end-to-end encrypted remote shell bridge for any AI agent.
# Works on Linux and macOS using only POSIX sh + curl + openssl.
#
# Usage:
#   sh -c "$(curl -fsSL https://raw.githubusercontent.com/erayarslan/ai0/main/ai0.sh)" _ <SID> <KEY> [--auto] [--relay URL]
#   AI0_SID=<SID> AI0_KEY=<KEY> sh ai0.sh [--auto] [--relay URL]

set -eu

AI0_RELAY="${AI0_RELAY:-https://ppng.io}"
AI0_SID="${AI0_SID:-}"
AI0_KEY="${AI0_KEY:-}"
AI0_AUTO="${AI0_AUTO:-0}"
AI0_POLL_TIMEOUT="${AI0_POLL_TIMEOUT:-55}"
AI0_MAX_IDLE="${AI0_MAX_IDLE:-1800}"

usage() {
    cat >&2 <<'EOF'
ai0 — attach an AI agent to this shell over an E2EE HTTPS rendezvous relay

Usage:
  sh ai0.sh <SID> <KEY> [--auto] [--relay URL]
  AI0_SID=<SID> AI0_KEY=<KEY> sh ai0.sh [--auto] [--relay URL]

Options:
  --auto         Skip per-command [y/N/a/q] approval prompt
  --relay URL    Override Piping Server relay (default: https://ppng.io)
  -h, --help     Show this help
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --auto)
            AI0_AUTO=1
            shift
            ;;
        --relay)
            [ $# -ge 2 ] || { echo "[ai0] error: --relay requires a URL" >&2; exit 2; }
            AI0_RELAY="$2"
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        -*)
            echo "[ai0] error: unknown flag $1" >&2
            usage
            exit 2
            ;;
        *)
            if [ -z "$AI0_SID" ]; then
                AI0_SID="$1"
            elif [ -z "$AI0_KEY" ]; then
                AI0_KEY="$1"
            else
                echo "[ai0] error: unexpected argument $1" >&2
                exit 2
            fi
            shift
            ;;
    esac
done

AI0_RELAY="${AI0_RELAY%/}"

if [ -z "$AI0_SID" ] || [ -z "$AI0_KEY" ]; then
    echo "[ai0] error: SID and KEY are required" >&2
    usage
    exit 2
fi

for dep in curl openssl awk fold tr; do
    if ! command -v "$dep" >/dev/null 2>&1; then
        echo "[ai0] error: required tool '$dep' not found on PATH" >&2
        exit 1
    fi
done

case "$AI0_RELAY" in
    https://*|http://127.0.0.1*|http://localhost*) ;;
    *)
        echo "[ai0] error: relay must use https:// (got $AI0_RELAY)" >&2
        exit 1
        ;;
esac

# --- Private working directory & cleanup ---
AI0_TMP="$(mktemp -d "${TMPDIR:-/tmp}/ai0.XXXXXX")"
chmod 700 "$AI0_TMP"

AI0_SEQ=0
AI0_CLOSED=0

sha256_str() {
    printf '%s' "$1" | openssl dgst -sha256 | awk '{print $NF}'
}

channel_id() {
    # Opaque 24-hex-char rendezvous path derived per (SID, dir, seq)
    sha256_str "ai0-ch:${AI0_SID}:$1:$2" | cut -c1-24
}

AI0_ENC_KEY="$(sha256_str "ai0-enc:${AI0_KEY}")"
AI0_MAC_KEY="$(sha256_str "ai0-mac:${AI0_KEY}")"

# Encrypt file $3 into envelope file $4 for (direction=$1, seq=$2)
# Wire format: v1:<dir>:<seq>:<iv_hex_32>:<ct_b64_single_line>:<mac_hex_64>
ai0_seal_file() {
    _dir="$1"
    _seq="$2"
    _in="$3"
    _out="$4"
    _iv="$(openssl rand -hex 16)"
    _hdr="v1:${_dir}:${_seq}:${_iv}:"
    _body="${AI0_TMP}/seal_body"

    printf '%s' "$_hdr" > "$_body"
    openssl enc -aes-256-cbc -e -a -K "$AI0_ENC_KEY" -iv "$_iv" -in "$_in" | tr -d '\r\n' >> "$_body"
    _mac="$(openssl dgst -sha256 -hmac "$AI0_MAC_KEY" < "$_body" | awk '{print $NF}')"
    cat "$_body" > "$_out"
    printf ':%s\n' "$_mac" >> "$_out"
    rm -f "$_body"
}

# Verify MAC & decrypt envelope file $3 into plaintext file $4 for expected (dir=$1, seq=$2)
ai0_open_file() {
    _exp_dir="$1"
    _exp_seq="$2"
    _in="$3"
    _out="$4"

    _clean="${AI0_TMP}/open_clean"
    tr -d '\r\n' < "$_in" > "$_clean"

    # Extract fields without blowing ARG_MAX on large ciphertext
    _prefix="$(cut -d: -f1-4 "$_clean")"
    _ver="$(printf '%s' "$_prefix" | cut -d: -f1)"
    _dir="$(printf '%s' "$_prefix" | cut -d: -f2)"
    _seq="$(printf '%s' "$_prefix" | cut -d: -f3)"
    _iv="$(printf '%s' "$_prefix" | cut -d: -f4)"
    _mac="$(awk -F: '{print $NF}' "$_clean")"

    if [ "$_ver" != "v1" ] || [ "$_dir" != "$_exp_dir" ] || [ "$_seq" != "$_exp_seq" ]; then
        rm -f "$_clean"
        return 1
    fi
    case "$_iv" in
        [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
        *) rm -f "$_clean"; return 1 ;;
    esac

    # Build signed prefix (everything before the final :mac)
    _signed="${AI0_TMP}/open_signed"
    awk -F: 'NF==6 { printf "%s:%s:%s:%s:%s", $1, $2, $3, $4, $5 }' "$_clean" > "$_signed"
    if [ ! -s "$_signed" ]; then
        rm -f "$_clean" "$_signed"
        return 1
    fi

    _calc_mac="$(openssl dgst -sha256 -hmac "$AI0_MAC_KEY" < "$_signed" | awk '{print $NF}')"
    if [ "$_calc_mac" != "$_mac" ]; then
        rm -f "$_clean" "$_signed"
        return 1
    fi

    _ct="${AI0_TMP}/open_ct"
    cut -d: -f5 "$_clean" | fold -w 64 > "$_ct"
    if ! openssl enc -aes-256-cbc -d -a -K "$AI0_ENC_KEY" -iv "$_iv" -in "$_ct" -out "$_out" 2>/dev/null; then
        rm -f "$_clean" "$_signed" "$_ct"
        return 1
    fi

    rm -f "$_clean" "$_signed" "$_ct"
    return 0
}

relay_post_file() {
    _ch="$1"
    _file="$2"
    _timeout="${3:-60}"
    _proto_args=""
    case "$AI0_RELAY" in
        https://*) _proto_args="--proto =https --tlsv1.2" ;;
    esac
    # shellcheck disable=SC2086
    _code="$(curl -sS $_proto_args --max-time "$_timeout" -X POST \
        -H "Content-Type: text/plain" \
        --data-binary "@${_file}" \
        -o /dev/null -w '%{http_code}' \
        "${AI0_RELAY}/${_ch}" 2>/dev/null || echo "000")"
    [ "$_code" = "200" ] || [ "$_code" = "201" ] || [ "$_code" = "204" ]
}

relay_get_file() {
    _ch="$1"
    _file="$2"
    _timeout="${3:-$AI0_POLL_TIMEOUT}"
    _proto_args=""
    case "$AI0_RELAY" in
        https://*) _proto_args="--proto =https --tlsv1.2" ;;
    esac
    : > "$_file"
    # shellcheck disable=SC2086
    _code="$(curl -sS $_proto_args --max-time "$_timeout" \
        -o "$_file" -w '%{http_code}' \
        "${AI0_RELAY}/${_ch}" 2>/dev/null || echo "000")"
    [ "$_code" = "200" ] && [ -s "$_file" ]
}

cleanup() {
    _rc=$?
    if [ "$AI0_CLOSED" -eq 0 ] && [ "$AI0_SEQ" -gt 0 ]; then
        # Best-effort disconnect notice if waiting on current seq output
        _bye_pt="${AI0_TMP}/bye_pt"
        _bye_env="${AI0_TMP}/bye_env"
        printf 'EXIT=130\nCWD=%s\n---\n[ai0] disconnected by target user\n' "$AI0_CWD" > "$_bye_pt"
        if ai0_seal_file "out" "$AI0_SEQ" "$_bye_pt" "$_bye_env" 2>/dev/null; then
            relay_post_file "$(channel_id "out" "$AI0_SEQ")" "$_bye_env" 2 || true
        fi
    fi
    rm -rf "$AI0_TMP"
    exit "$_rc"
}

trap cleanup INT TERM EXIT

AI0_CWD="$(pwd)"
AI0_OS="$(uname -s 2>/dev/null || echo unknown)"
AI0_ARCH="$(uname -m 2>/dev/null || echo unknown)"
AI0_HOST="$(hostname 2>/dev/null || echo unknown)"
AI0_USER="$(id -un 2>/dev/null || echo "${USER:-unknown}")"
AI0_SHELL="${SHELL:-/bin/sh}"

_mode_label="APPROVAL (prompt per command)"
[ "$AI0_AUTO" = "1" ] && _mode_label="AUTO (no confirmation prompt)"

echo "============================================================"
echo " ai0 — E2EE agent interface active"
echo " Host  : ${AI0_USER}@${AI0_HOST} (${AI0_OS}/${AI0_ARCH})"
echo " CWD   : ${AI0_CWD}"
echo " Relay : ${AI0_RELAY}"
echo " Mode  : ${_mode_label}"
echo " Press Ctrl+C at any time to disconnect."
echo "============================================================"

# --- Step 1: Send encrypted hello handshake (seq 0) ---
_hello_pt="${AI0_TMP}/hello_pt"
_hello_env="${AI0_TMP}/hello_env"
cat > "$_hello_pt" <<EOF
OS=${AI0_OS}
ARCH=${AI0_ARCH}
HOST=${AI0_HOST}
USER=${AI0_USER}
CWD=${AI0_CWD}
SHELL=${AI0_SHELL}
MODE=$( [ "$AI0_AUTO" = "1" ] && echo "auto" || echo "approval" )
EOF

ai0_seal_file "hello" 0 "$_hello_pt" "$_hello_env"
_hello_ch="$(channel_id "hello" 0)"
echo "[ai0] Waiting for agent handshake..."
_connected=0
_tries=0
while [ "$_tries" -lt 10 ]; do
    if relay_post_file "$_hello_ch" "$_hello_env" 45; then
        _connected=1
        break
    fi
    _tries=$((_tries + 1))
    echo "[ai0] Handshake retry (${_tries}/10)..."
done

if [ "$_connected" -ne 1 ]; then
    echo "[ai0] error: timed out waiting for agent to accept handshake" >&2
    exit 1
fi

echo "[ai0] Connected! Waiting for commands..."

# --- Step 2: Command loop (seq = 1, 2, ...) ---
AI0_SEQ=1
_idle_start="$(date +%s)"

while :; do
    _now="$(date +%s)"
    if [ $((_now - _idle_start)) -ge "$AI0_MAX_IDLE" ]; then
        echo "[ai0] Idle timeout reached (${AI0_MAX_IDLE}s). Disconnecting."
        AI0_CLOSED=1
        exit 0
    fi

    _cmd_ch="$(channel_id "cmd" "$AI0_SEQ")"
    _cmd_env="${AI0_TMP}/cmd_env"
    _cmd_pt="${AI0_TMP}/cmd_pt"

    if ! relay_get_file "$_cmd_ch" "$_cmd_env" "$AI0_POLL_TIMEOUT"; then
        continue
    fi

    if ! ai0_open_file "cmd" "$AI0_SEQ" "$_cmd_env" "$_cmd_pt"; then
        echo "[ai0] WARNING: rejected tampered or invalid payload on seq #${AI0_SEQ}" >&2
        continue
    fi

    _idle_start="$(date +%s)"
    _cmd="$(cat "$_cmd_pt")"

    if [ "$_cmd" = "__AI0_CLOSE__" ]; then
        echo "[ai0] Session closed cleanly by agent."
        AI0_CLOSED=1
        exit 0
    fi

    echo ""
    echo "[ai0 #${AI0_SEQ}] (${AI0_CWD}) \$ ${_cmd}"

    _run_it=1
    if [ "$AI0_AUTO" != "1" ]; then
        if [ -r /dev/tty ]; then
            printf '[ai0] Run command? [y]es / [N]o / [a]lways / [q]uit: ' > /dev/tty
            IFS= read -r _ans < /dev/tty || _ans="n"
        else
            echo "[ai0] error: no /dev/tty for approval (use --auto for non-interactive mode)" >&2
            _ans="n"
        fi
        case "$_ans" in
            y|Y|yes|YES) _run_it=1 ;;
            a|A|always|ALWAYS) AI0_AUTO=1; _run_it=1 ;;
            q|Q|quit|QUIT)
                _out_pt="${AI0_TMP}/out_pt"
                _out_env="${AI0_TMP}/out_env"
                printf 'EXIT=130\nCWD=%s\n---\n[ai0] session terminated by user\n' "$AI0_CWD" > "$_out_pt"
                ai0_seal_file "out" "$AI0_SEQ" "$_out_pt" "$_out_env"
                relay_post_file "$(channel_id "out" "$AI0_SEQ")" "$_out_env" 10 || true
                echo "[ai0] Disconnected by user."
                AI0_CLOSED=1
                exit 0
                ;;
            *) _run_it=0 ;;
        esac
    fi

    _out_raw="${AI0_TMP}/out_raw"
    _out_pt="${AI0_TMP}/out_pt"
    _out_env="${AI0_TMP}/out_env"
    _pwd_file="${AI0_TMP}/next_cwd"
    _rc_file="${AI0_TMP}/cmd_rc"
    rm -f "$_out_raw" "$_pwd_file" "$_rc_file"

    if [ "$_run_it" -eq 1 ]; then
        # Execute command in subshell preserving cwd on completion, streaming live to terminal
        _run_shell="/bin/sh"
        command -v bash >/dev/null 2>&1 && _run_shell="bash"
        (
            cd "$AI0_CWD" 2>/dev/null || true
            set +e
            "$_run_shell" -c "${_cmd}
__ai0_rc=\$?
pwd > \"\$1\"
exit \$__ai0_rc" _ "$_pwd_file"
            printf '%d' "$?" > "$_rc_file"
        ) 2>&1 | tee "$_out_raw"
        _rc="$(cat "$_rc_file" 2>/dev/null || echo 1)"
        if [ -s "$_pwd_file" ]; then
            _next_cwd="$(cat "$_pwd_file")"
            [ -d "$_next_cwd" ] && AI0_CWD="$_next_cwd"
        fi
    else
        echo "[ai0] Command rejected."
        printf '[ai0] command rejected by target user\n' > "$_out_raw"
        _rc=126
    fi

    printf 'EXIT=%s\nCWD=%s\n---\n' "$_rc" "$AI0_CWD" > "$_out_pt"
    cat "$_out_raw" >> "$_out_pt"

    ai0_seal_file "out" "$AI0_SEQ" "$_out_pt" "$_out_env"
    _out_ch="$(channel_id "out" "$AI0_SEQ")"

    _sent=0
    _send_tries=0
    while [ "$_send_tries" -lt 6 ]; do
        if relay_post_file "$_out_ch" "$_out_env" 45; then
            _sent=1
            break
        fi
        _send_tries=$((_send_tries + 1))
    done

    if [ "$_sent" -ne 1 ]; then
        echo "[ai0] WARNING: failed to deliver result for seq #${AI0_SEQ}" >&2
    fi

    AI0_SEQ=$((AI0_SEQ + 1))
done
