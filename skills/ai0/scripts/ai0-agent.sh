#!/bin/sh
# ai0-agent.sh — Zero-dependency agent-side controller for ai0 E2EE sessions.
# Requires only POSIX sh + curl + openssl.
#
# Subcommands:
#   init  [--relay URL] [--repo OWNER/REPO] [--ref REF]
#   wait  <state_file> [timeout_sec]
#   exec  <state_file> <command> [timeout_sec]
#   close <state_file>

set -eu

for dep in curl openssl awk fold tr; do
    if ! command -v "$dep" >/dev/null 2>&1; then
        echo "[ai0-agent] error: required tool '$dep' not found" >&2
        exit 1
    fi
done

sha256_str() {
    printf '%s' "$1" | openssl dgst -sha256 | awk '{print $NF}'
}

channel_id() {
    sha256_str "ai0-ch:${AI0_SID}:$1:$2" | cut -c1-24
}

ai0_seal_file() {
    _dir="$1"
    _seq="$2"
    _in="$3"
    _out="$4"
    _iv="$(openssl rand -hex 16)"
    _body="${AI0_TMP}/seal_body"
    printf 'v1:%s:%s:%s:' "$_dir" "$_seq" "$_iv" > "$_body"
    openssl enc -aes-256-cbc -e -a -K "$AI0_ENC_KEY" -iv "$_iv" -in "$_in" | tr -d '\r\n' >> "$_body"
    _mac="$(openssl dgst -sha256 -hmac "$AI0_MAC_KEY" < "$_body" | awk '{print $NF}')"
    cat "$_body" > "$_out"
    printf ':%s\n' "$_mac" >> "$_out"
    rm -f "$_body"
}

ai0_open_file() {
    _exp_dir="$1"
    _exp_seq="$2"
    _in="$3"
    _out="$4"
    _clean="${AI0_TMP}/open_clean"
    tr -d '\r\n' < "$_in" > "$_clean"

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
    _timeout="${3:-60}"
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

load_state() {
    _sf="$1"
    [ -r "$_sf" ] || { echo "[ai0-agent] error: state file not found: $_sf" >&2; exit 1; }
    # shellcheck disable=SC1090
    . "$_sf"
    AI0_ENC_KEY="$(sha256_str "ai0-enc:${AI0_KEY}")"
    AI0_MAC_KEY="$(sha256_str "ai0-mac:${AI0_KEY}")"
}

save_state() {
    _sf="$1"
    _tmp_sf="${_sf}.tmp.$$"
    umask 077
    cat > "$_tmp_sf" <<EOF
AI0_RELAY='${AI0_RELAY}'
AI0_SID='${AI0_SID}'
AI0_KEY='${AI0_KEY}'
AI0_SEQ='${AI0_SEQ}'
EOF
    chmod 600 "$_tmp_sf"
    mv -f "$_tmp_sf" "$_sf"
}

AI0_TMP="$(mktemp -d "${TMPDIR:-/tmp}/ai0-agent.XXXXXX")"
chmod 700 "$AI0_TMP"
trap 'rm -rf "$AI0_TMP"' INT TERM EXIT

cmd_init() {
    AI0_RELAY="${AI0_RELAY:-https://ppng.io}"
    _repo="${AI0_REPO:-erayarslan/ai0}"
    _ref="${AI0_REF:-main}"
    while [ $# -gt 0 ]; do
        case "$1" in
            --relay) AI0_RELAY="$2"; shift 2 ;;
            --repo) _repo="$2"; shift 2 ;;
            --ref) _ref="$2"; shift 2 ;;
            *) echo "[ai0-agent] unknown option: $1" >&2; exit 2 ;;
        esac
    done
    AI0_RELAY="${AI0_RELAY%/}"
    AI0_SID="$(openssl rand -hex 16)"
    AI0_KEY="$(openssl rand -hex 32)"
    AI0_SEQ=1

    _short="$(printf '%s' "$AI0_SID" | cut -c1-8)"
    _state="${TMPDIR:-/tmp}/ai0-session-${_short}.env"
    save_state "$_state"

    _relay_flag=""
    _ps_relay_flag=""
    if [ "$AI0_RELAY" != "https://ppng.io" ]; then
        _relay_flag=" --relay ${AI0_RELAY}"
        _ps_relay_flag=" -Relay ${AI0_RELAY}"
    fi

    cat <<EOF
STATE_FILE=${_state}
RELAY=${AI0_RELAY}
SID=${AI0_SID}

# Target PC one-liner (Linux / macOS):
sh -c "\$(curl -fsSL https://raw.githubusercontent.com/${_repo}/${_ref}/ai0.sh)" _ ${AI0_SID} ${AI0_KEY}${_relay_flag}

# Target PC one-liner (Windows PowerShell):
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/${_repo}/${_ref}/ai0.ps1))) ${AI0_SID} ${AI0_KEY}${_ps_relay_flag}
EOF
}

cmd_wait() {
    [ $# -ge 1 ] || { echo "usage: ai0-agent.sh wait <state_file> [timeout_sec]" >&2; exit 2; }
    _state="$1"
    _budget="${2:-300}"
    load_state "$_state"

    _hello_ch="$(channel_id "hello" 0)"
    _env="${AI0_TMP}/hello_env"
    _pt="${AI0_TMP}/hello_pt"
    _deadline=$(( $(date +%s) + _budget ))

    while :; do
        _rem=$(( _deadline - $(date +%s) ))
        if [ "$_rem" -le 0 ]; then
            echo "[ai0-agent] error: timed out waiting for target PC handshake" >&2
            exit 1
        fi
        _step=55
        [ "$_rem" -lt "$_step" ] && _step="$_rem"

        if relay_get_file "$_hello_ch" "$_env" "$_step"; then
            if ai0_open_file "hello" 0 "$_env" "$_pt"; then
                echo "CONNECTED=1"
                cat "$_pt"
                return 0
            else
                echo "[ai0-agent] warning: ignored invalid handshake packet" >&2
            fi
        fi
    done
}

cmd_exec() {
    [ $# -ge 2 ] || { echo "usage: ai0-agent.sh exec <state_file> <command> [timeout_sec]" >&2; exit 2; }
    _state="$1"
    _command="$2"
    _timeout="${3:-120}"
    load_state "$_state"

    _cmd_pt="${AI0_TMP}/cmd_pt"
    _cmd_env="${AI0_TMP}/cmd_env"
    printf '%s' "$_command" > "$_cmd_pt"
    ai0_seal_file "cmd" "$AI0_SEQ" "$_cmd_pt" "$_cmd_env"

    _cmd_ch="$(channel_id "cmd" "$AI0_SEQ")"
    _sent=0
    _send_deadline=$(( $(date +%s) + 60 ))
    while [ "$(date +%s)" -lt "$_send_deadline" ]; do
        if relay_post_file "$_cmd_ch" "$_cmd_env" 30; then
            _sent=1
            break
        fi
    done
    if [ "$_sent" -ne 1 ]; then
        echo "[ai0-agent] error: failed to deliver command #${AI0_SEQ} (target offline?)" >&2
        exit 1
    fi

    _out_ch="$(channel_id "out" "$AI0_SEQ")"
    _out_env="${AI0_TMP}/out_env"
    _out_pt="${AI0_TMP}/out_pt"
    _out_deadline=$(( $(date +%s) + _timeout ))
    _got=0
    while :; do
        _rem=$(( _out_deadline - $(date +%s) ))
        [ "$_rem" -le 0 ] && break
        _step=55
        [ "$_rem" -lt "$_step" ] && _step="$_rem"
        if relay_get_file "$_out_ch" "$_out_env" "$_step"; then
            if ai0_open_file "out" "$AI0_SEQ" "$_out_env" "$_out_pt"; then
                _got=1
                break
            else
                echo "[ai0-agent] warning: rejected tampered output on seq #${AI0_SEQ}" >&2
            fi
        fi
    done

    if [ "$_got" -ne 1 ]; then
        echo "[ai0-agent] error: timed out waiting for output of seq #${AI0_SEQ}" >&2
        exit 1
    fi

    AI0_SEQ=$((AI0_SEQ + 1))
    save_state "$_state"

    cat "$_out_pt"
}

cmd_close() {
    [ $# -ge 1 ] || { echo "usage: ai0-agent.sh close <state_file>" >&2; exit 2; }
    _state="$1"
    load_state "$_state"

    _cmd_pt="${AI0_TMP}/close_pt"
    _cmd_env="${AI0_TMP}/close_env"
    printf '%s' "__AI0_CLOSE__" > "$_cmd_pt"
    ai0_seal_file "cmd" "$AI0_SEQ" "$_cmd_pt" "$_cmd_env"
    relay_post_file "$(channel_id "cmd" "$AI0_SEQ")" "$_cmd_env" 15 || true
    rm -f "$_state"
    echo "CLOSED=1"
}

case "${1:-}" in
    init) shift; cmd_init "$@" ;;
    wait) shift; cmd_wait "$@" ;;
    exec) shift; cmd_exec "$@" ;;
    close) shift; cmd_close "$@" ;;
    *)
        echo "Usage: ai0-agent.sh <init|wait|exec|close> ..." >&2
        exit 2
        ;;
esac
