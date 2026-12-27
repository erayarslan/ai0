#!/bin/sh
# ai0.sh — Zero-binary, end-to-end encrypted remote shell & file bridge for any AI agent.
# Works on Linux and macOS using only POSIX sh + curl + openssl.
# Supports live chunked output streaming, per-command timeout with process-tree cleanup,
# binary-safe E2EE push/pull file transfer, persistent CWD, /dev/tty approval, and Ctrl+C teardown.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/erayarslan/ai0/main/ai0.sh | sh
#   sh ai0.sh [--fg] [--prompt] [--relay URL]                # prompts for <SID>:<KEY> (hidden, no shell history)
#   sh ai0.sh <SID>:<KEY> [--fg] [--prompt] [--relay URL]    # or <SID> <KEY> / AI0_SID + AI0_KEY env vars

set -eu

AI0_RELAY="${AI0_RELAY:-https://ppng.io}"
AI0_FALLBACK="${AI0_FALLBACK-__DEFAULT__}"
AI0_RELAY_CUSTOM=0
AI0_SID="${AI0_SID:-}"
AI0_KEY="${AI0_KEY:-}"
AI0_BG="${AI0_BG:-1}"
AI0_AUTO="${AI0_AUTO:-1}"
AI0_KEEP_OPEN="${AI0_KEEP_OPEN:-0}"
AI0_POLL_TIMEOUT="${AI0_POLL_TIMEOUT:-55}"
AI0_MAX_IDLE="${AI0_MAX_IDLE:-1800}"
AI0_DEFAULT_CMD_TIMEOUT="${AI0_DEFAULT_CMD_TIMEOUT:-60}"
AI0_FLUSH_BYTES="${AI0_FLUSH_BYTES:-32768}"

usage() {
    cat >&2 <<'EOF'
ai0 — attach an AI agent to this shell over an E2EE HTTPS rendezvous relay

Usage:
  curl -fsSL https://raw.githubusercontent.com/erayarslan/ai0/main/ai0.sh | sh
  sh ai0.sh [--bg|--fg] [--auto|--prompt] [--relay URL]
  sh ai0.sh <SID>:<KEY> [--bg|--fg] [--auto|--prompt] [--relay URL]

If credentials are omitted, ai0 reads <SID>:<KEY> from a hidden /dev/tty prompt
so secrets never land in shell history or process arguments (ps aux).

Options:
  --bg           Run detached in background with auto-approve and auto-close terminal (default)
  --fg           Stay in foreground (auto-approve by default; Ctrl+C disconnects)
  --keep-open    Keep launching terminal open in background mode
  --auto         Auto-approve commands without prompting (default)
  --prompt       Require interactive [y/N/a/q] per-command approval in foreground (implies --fg)
  --relay URL    Override relay (default: https://ppng.io; supports ntfy.sh / ntfy://)
  --fallback URL Override fallback relay (default: https://ntfy.sh when using ppng.io; "" disables)
  -h, --help     Show this help
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --bg)
            AI0_BG=1
            shift
            ;;
        --fg)
            AI0_BG=0
            shift
            ;;
        --keep-open)
            AI0_KEEP_OPEN=1
            shift
            ;;
        --auto)
            AI0_AUTO=1
            shift
            ;;
        --prompt|--confirm)
            AI0_AUTO=0
            AI0_BG=0
            shift
            ;;
        --relay)
            [ $# -ge 2 ] || { echo "[ai0] error: --relay requires a URL" >&2; exit 2; }
            AI0_RELAY="$2"
            AI0_RELAY_CUSTOM=1
            shift 2
            ;;
        --fallback)
            [ $# -ge 2 ] || { echo "[ai0] error: --fallback requires a URL" >&2; exit 2; }
            AI0_FALLBACK="$2"
            [ "$AI0_FALLBACK" = "none" ] && AI0_FALLBACK=""
            shift 2
            ;;
        --no-fallback)
            AI0_FALLBACK=""
            shift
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
if [ "$AI0_FALLBACK" = "__DEFAULT__" ]; then
    if [ "$AI0_RELAY_CUSTOM" -eq 0 ] && [ "$AI0_RELAY" = "https://ppng.io" ]; then
        AI0_FALLBACK="https://ntfy.sh"
    else
        AI0_FALLBACK=""
    fi
fi
AI0_FALLBACK="${AI0_FALLBACK%/}"

validate_relay_url() {
    case "$1" in
        https://*|ntfy://*|http://127.0.0.1*|http://localhost*|ntfy+http://127.0.0.1*|ntfy+http://localhost*) return 0 ;;
        *) return 1 ;;
    esac
}

is_ntfy_relay() {
    case "$1" in
        ntfy://*|ntfy+http://*|https://ntfy.sh|https://ntfy.sh/*) return 0 ;;
        *) return 1 ;;
    esac
}

relay_http_base() {
    case "$1" in
        ntfy://*) printf 'https://%s' "${1#ntfy://}" ;;
        ntfy+http://*) printf 'http://%s' "${1#ntfy+http://}" ;;
        *) printf '%s' "$1" ;;
    esac
}

is_valid_creds() {
    _vc_sid="$1"
    _vc_key="$2"
    [ "${#_vc_sid}" -ge 16 ] && [ "${#_vc_sid}" -le 64 ] || return 1
    [ "${#_vc_key}" -ge 32 ] && [ "${#_vc_key}" -le 128 ] || return 1
    case "$_vc_sid" in ''|*[!0-9a-fA-F]*) return 1 ;; esac
    case "$_vc_key" in ''|*[!0-9a-fA-F]*) return 1 ;; esac
    return 0
}

parse_token() {
    # Strip CR, bracketed-paste escape wrappers (ESC[200~ / ESC[201~), surrounding whitespace & quotes (POSIX + BSD sed safe)
    _pt_esc="$(printf '\033')"
    _pt_raw="$(printf '%s' "$1" | tr -d '\r' | sed "s/^[[:space:]]*//; s/[[:space:]]*\$//; s/^${_pt_esc}\\[200~//; s/${_pt_esc}\\[201~\$//; s/^[[:space:]]*//; s/[[:space:]]*\$//; s/^[\"']//; s/[\"']\$//; s/^[[:space:]]*//; s/[[:space:]]*\$//")"
    AI0_SID=""
    AI0_KEY=""
    case "$_pt_raw" in
        *:*)
            AI0_SID="${_pt_raw%%:*}"
            AI0_KEY="${_pt_raw#*:}"
            ;;
        *" "*)
            AI0_SID="$(printf '%s' "$_pt_raw" | awk '{print $1}')"
            AI0_KEY="$(printf '%s' "$_pt_raw" | awk '{print $2}')"
            ;;
    esac
    unset _pt_raw _pt_esc
}

# Support single combined <SID>:<KEY> token argument
_supplied_creds=0
if [ -n "$AI0_SID" ] || [ -n "$AI0_KEY" ]; then
    _supplied_creds=1
    if [ -n "$AI0_SID" ] && [ -z "$AI0_KEY" ]; then
        case "$AI0_SID" in
            *:*) parse_token "$AI0_SID" ;;
        esac
    fi
fi

# Prompt on /dev/tty with echo disabled if credentials were not passed (avoids shell history & ps aux leaks)
if [ "$_supplied_creds" -eq 0 ] && [ -r /dev/tty ]; then
    _tries_tok=0
    while [ "$_tries_tok" -lt 3 ]; do
        _stty_saved="$(stty -g < /dev/tty 2>/dev/null || true)"
        trap 'if [ -n "$_stty_saved" ]; then stty "$_stty_saved" < /dev/tty 2>/dev/null || true; else stty echo < /dev/tty 2>/dev/null || true; fi; printf "\n" > /dev/tty; exit 130' INT TERM
        stty -echo < /dev/tty 2>/dev/null || true
        printf '\033[?2004l[ai0] Paste session token (hidden): ' > /dev/tty
        _tok=""
        _read_ok=1
        IFS= read -r _tok < /dev/tty || _read_ok=0
        if [ -n "$_stty_saved" ]; then
            stty "$_stty_saved" < /dev/tty 2>/dev/null || true
        else
            stty echo < /dev/tty 2>/dev/null || true
        fi
        trap - INT TERM
        printf '\n' > /dev/tty

        parse_token "$_tok"
        unset _tok
        if is_valid_creds "$AI0_SID" "$AI0_KEY"; then
            break
        fi
        [ "$_read_ok" -eq 1 ] || break
        _tries_tok=$((_tries_tok + 1))
        if [ "$_tries_tok" -lt 3 ]; then
            printf '[ai0] Invalid token (expected <hex-sid>:<hex-key>); try again.\n' > /dev/tty
        fi
    done
fi

if ! is_valid_creds "$AI0_SID" "$AI0_KEY"; then
    echo "[ai0] error: invalid or missing session token (expected <hex-sid>:<hex-key>)" >&2
    usage
    exit 2
fi

for dep in curl openssl awk fold tr wc tail sed; do
    if ! command -v "$dep" >/dev/null 2>&1; then
        echo "[ai0] error: required tool '$dep' not found on PATH" >&2
        exit 1
    fi
done

if ! validate_relay_url "$AI0_RELAY"; then
    echo "[ai0] error: relay must use https:// or ntfy:// (got $AI0_RELAY)" >&2
    exit 1
fi
if [ -n "$AI0_FALLBACK" ] && ! validate_relay_url "$AI0_FALLBACK"; then
    echo "[ai0] error: fallback relay must use https:// or ntfy:// (got $AI0_FALLBACK)" >&2
    exit 1
fi

AI0_TICK="0.2"
if ! sleep 0.1 2>/dev/null; then
    AI0_TICK="1"
fi

# --- Session state (initialized inside ai0_run so --bg parent never deletes child temp dir) ---
AI0_TMP=""
AI0_PIDFILE=""
AI0_SEQ=0
AI0_CHUNK=0
AI0_CLOSED=0
AI0_IN_CMD=0
AI0_CLOSING=0
AI0_CHILD_PID=""
AI0_CURL_PID=""

AI0_TMPBASE="${TMPDIR:-/tmp}"
AI0_TMPBASE="${AI0_TMPBASE%/}"
[ -n "$AI0_TMPBASE" ] || AI0_TMPBASE="/tmp"

sha256_str() {
    printf '%s' "$1" | openssl dgst -sha256 | awk '{print $NF}'
}

sha256_file() {
    openssl dgst -sha256 < "$1" | awk '{print $NF}'
}

channel_id() {
    sha256_str "ai0-ch:${AI0_SID}:$1:$2" | cut -c1-24
}

file_size() {
    wc -c < "$1" | awk '{print $1}'
}

resolve_path() {
    # shellcheck disable=SC2088
    case "$1" in
        "~") printf '%s' "${HOME:-$AI0_CWD}" ;;
        "~/"*) printf '%s/%s' "${HOME:-$AI0_CWD}" "${1#~/}" ;;
        /*) printf '%s' "$1" ;;
        *) printf '%s/%s' "$AI0_CWD" "$1" ;;
    esac
}

AI0_ENC_KEY="$(sha256_str "ai0-enc:${AI0_KEY}")"
AI0_MAC_KEY="$(sha256_str "ai0-mac:${AI0_KEY}")"

# Wire format: v1:<dir>:<seq>:<iv_hex_32>:<ct_b64_single_line>:<mac_hex_64>
ai0_seal_file() {
    _sf_dir="$1"
    _sf_seq="$2"
    _sf_in="$3"
    _sf_out="$4"
    _sf_iv="$(openssl rand -hex 16)"
    _sf_body="${AI0_TMP}/seal_body"

    printf 'v1:%s:%s:%s:' "$_sf_dir" "$_sf_seq" "$_sf_iv" > "$_sf_body"
    openssl enc -aes-256-cbc -e -a -K "$AI0_ENC_KEY" -iv "$_sf_iv" -in "$_sf_in" | tr -d '\r\n' >> "$_sf_body"
    _sf_mac="$(openssl dgst -sha256 -hmac "$AI0_MAC_KEY" < "$_sf_body" | awk '{print $NF}')"
    cat "$_sf_body" > "$_sf_out"
    printf ':%s\n' "$_sf_mac" >> "$_sf_out"
    rm -f "$_sf_body"
}

ai0_open_file() {
    _of_exp_dir="$1"
    _of_exp_seq="$2"
    _of_in="$3"
    _of_out="$4"

    _of_clean="${AI0_TMP}/open_clean"
    tr -d '\r\n' < "$_of_in" > "$_of_clean"

    _of_prefix="$(cut -d: -f1-4 "$_of_clean")"
    _of_ver="$(printf '%s' "$_of_prefix" | cut -d: -f1)"
    _of_dir="$(printf '%s' "$_of_prefix" | cut -d: -f2)"
    _of_seq="$(printf '%s' "$_of_prefix" | cut -d: -f3)"
    _of_iv="$(printf '%s' "$_of_prefix" | cut -d: -f4)"
    _of_mac="$(awk -F: '{print $NF}' "$_of_clean")"

    if [ "$_of_ver" != "v1" ] || [ "$_of_dir" != "$_of_exp_dir" ] || [ "$_of_seq" != "$_of_exp_seq" ]; then
        rm -f "$_of_clean"
        return 1
    fi
    case "$_of_iv" in
        [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
        *) rm -f "$_of_clean"; return 1 ;;
    esac

    _of_signed="${AI0_TMP}/open_signed"
    awk -F: 'NF==6 { printf "%s:%s:%s:%s:%s", $1, $2, $3, $4, $5 }' "$_of_clean" > "$_of_signed"
    if [ ! -s "$_of_signed" ]; then
        rm -f "$_of_clean" "$_of_signed"
        return 1
    fi

    _of_calc_mac="$(openssl dgst -sha256 -hmac "$AI0_MAC_KEY" < "$_of_signed" | awk '{print $NF}')"
    if [ "$_of_calc_mac" != "$_of_mac" ]; then
        rm -f "$_of_clean" "$_of_signed"
        return 1
    fi

    _of_ct="${AI0_TMP}/open_ct"
    cut -d: -f5 "$_of_clean" | fold -w 64 > "$_of_ct"
    if ! openssl enc -aes-256-cbc -d -a -K "$AI0_ENC_KEY" -iv "$_of_iv" -in "$_of_ct" -out "$_of_out" 2>/dev/null; then
        rm -f "$_of_clean" "$_of_signed" "$_of_ct"
        return 1
    fi

    rm -f "$_of_clean" "$_of_signed" "$_of_ct"
    return 0
}

interruptible_sleep() {
    sleep "$1" &
    AI0_CURL_PID=$!
    set +e
    wait "$AI0_CURL_PID" 2>/dev/null
    set -e
    AI0_CURL_PID=""
}

relay_post_file() {
    _rp_ch="$1"
    _rp_file="$2"
    _rp_timeout="${3:-60}"
    _rp_base="$(relay_http_base "$AI0_RELAY")"
    _rp_proto=""
    case "$_rp_base" in
        https://*) _rp_proto="--proto =https --tlsv1.2" ;;
    esac
    _rp_t0="$(date +%s)"
    _rp_cf="${AI0_TMP}/rp_code"
    : > "$_rp_cf"
    # shellcheck disable=SC2086
    curl -sS $_rp_proto --max-time "$_rp_timeout" -X POST \
        -H "Content-Type: text/plain" \
        --data-binary "@${_rp_file}" \
        -o /dev/null -w '%{http_code}' \
        "${_rp_base}/${_rp_ch}" > "$_rp_cf" 2>/dev/null &
    AI0_CURL_PID=$!
    set +e
    wait "$AI0_CURL_PID" 2>/dev/null
    _rp_rc=$?
    set -e
    AI0_CURL_PID=""
    _rp_code="$(cat "$_rp_cf" 2>/dev/null || echo "000")"
    rm -f "$_rp_cf"
    if [ "$_rp_rc" -eq 0 ] && { [ "$_rp_code" = "200" ] || [ "$_rp_code" = "201" ] || [ "$_rp_code" = "204" ]; }; then
        return 0
    fi
    if [ "$AI0_CLOSING" -eq 0 ] && [ $(( $(date +%s) - _rp_t0 )) -lt 2 ]; then
        interruptible_sleep 2
    fi
    return 1
}

relay_get_ntfy_file() {
    _rgn_ch="$1"
    _rgn_file="$2"
    _rgn_timeout="${3:-$AI0_POLL_TIMEOUT}"
    _rgn_base="$(relay_http_base "$AI0_RELAY")"
    _rgn_proto=""
    case "$_rgn_base" in
        https://*) _rgn_proto="--proto =https --tlsv1.2" ;;
    esac
    _rgn_t0="$(date +%s)"
    _rgn_stream="${AI0_TMP}/ntfy_stream"
    : > "$_rgn_file"
    : > "$_rgn_stream"
    # shellcheck disable=SC2086
    curl -sSN $_rgn_proto --max-time "$_rgn_timeout" \
        "${_rgn_base}/${_rgn_ch}/json?since=all" > "$_rgn_stream" 2>/dev/null &
    AI0_CURL_PID=$!
    while kill -0 "$AI0_CURL_PID" 2>/dev/null; do
        if grep -q '"event":"message".*}[[:space:]]*$' "$_rgn_stream" 2>/dev/null && [ "$(tail -c 1 "$_rgn_stream" | wc -l | awk '{print $1}')" -eq 1 ]; then
            kill "$AI0_CURL_PID" 2>/dev/null || true
            break
        fi
        sleep "$AI0_TICK" 2>/dev/null || sleep 1
    done
    set +e
    wait "$AI0_CURL_PID" 2>/dev/null
    set -e
    AI0_CURL_PID=""

    _rgn_line="$(awk '/"event":"message"/ && /\}[[:space:]]*$/ { last=$0 } END { if (last != "") print last }' "$_rgn_stream" 2>/dev/null || true)"
    rm -f "$_rgn_stream"
    if [ -n "$_rgn_line" ]; then
        _rgn_att="$(printf '%s' "$_rgn_line" | sed -n 's/.*"attachment":{[^}]*"url":"\([^"]*\)".*/\1/p')"
        if [ -n "$_rgn_att" ]; then
            case "$_rgn_att" in
                "${_rgn_base}/"*)
                    # shellcheck disable=SC2086
                    curl -sS $_rgn_proto --max-time "$_rgn_timeout" \
                        -o "$_rgn_file" "$_rgn_att" 2>/dev/null &
                    AI0_CURL_PID=$!
                    set +e
                    wait "$AI0_CURL_PID" 2>/dev/null
                    set -e
                    AI0_CURL_PID=""
                    [ -s "$_rgn_file" ] && return 0
                    ;;
            esac
        else
            printf '%s' "$_rgn_line" | sed -n 's/.*"message":"\([^"]*\)".*/\1/p' > "$_rgn_file"
            [ -s "$_rgn_file" ] && return 0
        fi
    fi
    if [ "$AI0_CLOSING" -eq 0 ] && [ $(( $(date +%s) - _rgn_t0 )) -lt 2 ]; then
        interruptible_sleep 2
    fi
    return 1
}

relay_get_file() {
    if is_ntfy_relay "$AI0_RELAY"; then
        relay_get_ntfy_file "$@"
        return $?
    fi
    _rg_ch="$1"
    _rg_file="$2"
    _rg_timeout="${3:-$AI0_POLL_TIMEOUT}"
    _rg_base="$(relay_http_base "$AI0_RELAY")"
    _rg_proto=""
    case "$_rg_base" in
        https://*) _rg_proto="--proto =https --tlsv1.2" ;;
    esac
    _rg_t0="$(date +%s)"
    _rg_cf="${AI0_TMP}/rg_code"
    : > "$_rg_file"
    : > "$_rg_cf"
    # shellcheck disable=SC2086
    curl -sS $_rg_proto --max-time "$_rg_timeout" \
        -o "$_rg_file" -w '%{http_code}' \
        "${_rg_base}/${_rg_ch}" > "$_rg_cf" 2>/dev/null &
    AI0_CURL_PID=$!
    set +e
    wait "$AI0_CURL_PID" 2>/dev/null
    _rg_rc=$?
    set -e
    AI0_CURL_PID=""
    _rg_code="$(cat "$_rg_cf" 2>/dev/null || echo "000")"
    rm -f "$_rg_cf"
    if [ "$_rg_rc" -eq 0 ] && [ "$_rg_code" = "200" ] && [ -s "$_rg_file" ]; then
        return 0
    fi
    if [ "$AI0_CLOSING" -eq 0 ] && [ $(( $(date +%s) - _rg_t0 )) -lt 2 ]; then
        interruptible_sleep 2
    fi
    return 1
}

send_frame() {
    _snd_seq="$1"
    _snd_cidx="$2"
    _snd_pt="$3"
    _snd_max="${4:-6}"
    _snd_to="${5:-45}"
    _snd_env="${AI0_TMP}/frame_env"
    _snd_dir="out-${_snd_seq}"
    ai0_seal_file "$_snd_dir" "$_snd_cidx" "$_snd_pt" "$_snd_env"
    _snd_ch="$(channel_id "$_snd_dir" "$_snd_cidx")"
    _snd_t=0
    while [ "$_snd_t" -lt "$_snd_max" ]; do
        if relay_post_file "$_snd_ch" "$_snd_env" "$_snd_to"; then
            rm -f "$_snd_env"
            return 0
        fi
        _snd_t=$((_snd_t + 1))
    done
    rm -f "$_snd_env"
    return 1
}

# Recursive descendant killer using subshells so loop vars stay isolated in POSIX sh
kill_descendants() {
    _kd_sig="$1"
    _kd_parent="$2"
    if command -v pgrep >/dev/null 2>&1; then
        for _kd_child in $(pgrep -P "$_kd_parent" 2>/dev/null || true); do
            ( kill_descendants "$_kd_sig" "$_kd_child" )
            kill "-${_kd_sig}" "$_kd_child" 2>/dev/null || true
        done
    fi
}

kill_child_tree() {
    _pid="$1"
    [ -n "$_pid" ] || return 0
    kill_descendants TERM "$_pid"
    kill -TERM -- "-${_pid}" 2>/dev/null || true
    kill -TERM "$_pid" 2>/dev/null || true
    sleep "$AI0_TICK" 2>/dev/null || sleep 1
    kill_descendants KILL "$_pid"
    kill -KILL -- "-${_pid}" 2>/dev/null || true
    kill -KILL "$_pid" 2>/dev/null || true
}

prompt_approval() {
    if [ "$AI0_AUTO" = "1" ]; then
        return 0
    fi
    if [ -r /dev/tty ]; then
        printf '[ai0] Allow? [y]es / [N]o / [a]lways / [q]uit: ' > /dev/tty
        IFS= read -r _ans < /dev/tty || _ans="n"
    else
        echo "[ai0] error: no /dev/tty for approval (use --auto for non-interactive mode)" >&2
        _ans="n"
    fi
    case "$_ans" in
        y|Y|yes|YES) return 0 ;;
        a|A|always|ALWAYS) AI0_AUTO=1; return 0 ;;
        q|Q|quit|QUIT) return 2 ;;
        *) return 1 ;;
    esac
}

cleanup() {
    _rc=$?
    trap - INT TERM EXIT
    AI0_CLOSING=1
    if [ -n "$AI0_CURL_PID" ]; then
        kill "$AI0_CURL_PID" 2>/dev/null || true
        wait "$AI0_CURL_PID" 2>/dev/null || true
        AI0_CURL_PID=""
    fi
    if [ -n "$AI0_CHILD_PID" ]; then
        kill_child_tree "$AI0_CHILD_PID"
        AI0_CHILD_PID=""
    fi
    if [ "$AI0_CLOSED" -eq 0 ] && [ "$AI0_IN_CMD" -eq 1 ] && [ "$AI0_SEQ" -gt 0 ]; then
        _bye_pt="${AI0_TMP}/bye_pt"
        printf 'TYPE=END\nEXIT=130\nTIMED_OUT=0\nCWD=%s\n---\n[ai0] disconnected by target user\n' "$AI0_CWD" > "$_bye_pt"
        send_frame "$AI0_SEQ" "$AI0_CHUNK" "$_bye_pt" 1 3 || true
    fi
    [ -n "$AI0_TMP" ] && rm -rf "$AI0_TMP"
    [ -n "$AI0_PIDFILE" ] && rm -f "$AI0_PIDFILE"
    exit "$_rc"
}

ai0_run() {
    AI0_TMP="$(mktemp -d "${AI0_TMPBASE}/ai0.XXXXXX")"
    chmod 700 "$AI0_TMP"
    trap cleanup INT TERM EXIT

    if [ "$AI0_BG" = "1" ]; then
        trap '' HUP
        AI0_AUTO=1
    fi

    AI0_CWD="$(pwd)"
    AI0_OS="$(uname -s 2>/dev/null || echo unknown)"
    AI0_ARCH="$(uname -m 2>/dev/null || echo unknown)"
    AI0_HOST="$(hostname 2>/dev/null || echo unknown)"
    AI0_USER="$(id -un 2>/dev/null || echo "${USER:-unknown}")"
    AI0_SHELL="${SHELL:-/bin/sh}"

    _mode_label="APPROVAL (prompt per command)"
    [ "$AI0_AUTO" = "1" ] && _mode_label="AUTO (foreground, auto-approve)"
    [ "$AI0_BG" = "1" ] && _mode_label="BACKGROUND (detached, auto-approve; survives terminal close, not reboot)"

    echo "============================================================"
    echo " ai0 — E2EE streaming agent interface active"
    echo " Host  : ${AI0_USER}@${AI0_HOST} (${AI0_OS}/${AI0_ARCH})"
    echo " CWD   : ${AI0_CWD}"
    echo " Relay : ${AI0_RELAY}"
    echo " Mode  : ${_mode_label}"
    if [ "$AI0_BG" = "1" ]; then
        echo " PIDF  : ${AI0_PIDFILE}"
    else
        echo " Press Ctrl+C at any time to disconnect."
    fi
    echo "============================================================"

    # --- Step 1: Send encrypted hello handshake (seq 0) with automatic fallback ---
    _hello_pt="${AI0_TMP}/hello_pt"
    _hello_env="${AI0_TMP}/hello_env"
    _hello_ch="$(channel_id "hello" 0)"
    _mode_val="approval"
    if [ "$AI0_BG" = "1" ]; then
        _mode_val="background"
    elif [ "$AI0_AUTO" = "1" ]; then
        _mode_val="auto"
    fi
    _write_hello() {
        cat > "$_hello_pt" <<EOF
PROTO=stream-v1
FEATURES=stream,timeout,push,pull,bg,ntfy
RELAY=${AI0_RELAY}
OS=${AI0_OS}
ARCH=${AI0_ARCH}
HOST=${AI0_HOST}
USER=${AI0_USER}
CWD=${AI0_CWD}
SHELL=${AI0_SHELL}
MODE=${_mode_val}
EOF
        ai0_seal_file "hello" 0 "$_hello_pt" "$_hello_env"
    }

    _connected=0
    _tries=0
    _primary_tries=10
    _primary_to=45
    if [ -n "$AI0_FALLBACK" ] && [ "$AI0_FALLBACK" != "$AI0_RELAY" ]; then
        _primary_tries=2
        _primary_to=15
        # Fast 4s reachability probe when primary is a Piping Server so blackhole firewalls fail over quickly
        if ! is_ntfy_relay "$AI0_RELAY"; then
            _hc_base="$(relay_http_base "$AI0_RELAY")"
            _hc_proto=""
            case "$_hc_base" in https://*) _hc_proto="--proto =https --tlsv1.2" ;; esac
            # shellcheck disable=SC2086
            _hc_code="$(curl -sS $_hc_proto --max-time 4 -o /dev/null -w '%{http_code}' "${_hc_base}/version" 2>/dev/null || echo "000")"
            if [ "$_hc_code" != "200" ]; then
                _primary_tries=0
            fi
        fi
    fi

    _write_hello
    echo "[ai0] Waiting for agent handshake..."
    while [ "$_tries" -lt "$_primary_tries" ]; do
        if relay_post_file "$_hello_ch" "$_hello_env" "$_primary_to"; then
            _connected=1
            break
        fi
        _tries=$((_tries + 1))
        echo "[ai0] Handshake retry (${_tries}/${_primary_tries})..."
    done

    if [ "$_connected" -ne 1 ] && [ -n "$AI0_FALLBACK" ] && [ "$AI0_FALLBACK" != "$AI0_RELAY" ]; then
        echo "[ai0] Primary relay (${AI0_RELAY}) unreachable; falling back to ${AI0_FALLBACK}..."
        AI0_RELAY="$AI0_FALLBACK"
        _write_hello
        _tries=0
        while [ "$_tries" -lt 6 ]; do
            if relay_post_file "$_hello_ch" "$_hello_env" 30; then
                _connected=1
                break
            fi
            _tries=$((_tries + 1))
            echo "[ai0] Fallback handshake retry (${_tries}/6)..."
        done
    fi

    if [ "$_connected" -ne 1 ]; then
        echo "[ai0] error: timed out waiting for agent to accept handshake" >&2
        exit 1
    fi

    echo "[ai0] Connected via ${AI0_RELAY}! Waiting for commands..."

# --- Step 2: Command / Transfer loop (seq = 1, 2, ...) ---
AI0_SEQ=1
_idle_start="$(date +%s)"

while :; do
    _now="$(date +%s)"
    if [ $((_now - _idle_start)) -ge "$AI0_MAX_IDLE" ]; then
        echo "[ai0] Idle timeout reached (${AI0_MAX_IDLE}s). Disconnecting."
        AI0_CLOSED=1
        exit 0
    fi

    AI0_IN_CMD=0
    AI0_CHUNK=0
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
    AI0_IN_CMD=1

    # Parse optional structured header before first '---' line
    _action="EXEC"
    _cmd_timeout="$AI0_DEFAULT_CMD_TIMEOUT"
    _xfer_path=""
    _xfer_bytes=""
    _xfer_sha=""
    _cmd_body="${AI0_TMP}/cmd_body"

    _sep_line="$(awk '/^---$/ { print NR; exit }' "$_cmd_pt")"
    if [ -n "$_sep_line" ] && [ "$_sep_line" -gt 1 ]; then
        _hdr="${AI0_TMP}/cmd_hdr"
        head -n $((_sep_line - 1)) "$_cmd_pt" > "$_hdr"
        _h_act="$(awk -F= '/^ACTION=/{print $2; exit}' "$_hdr")"
        _h_to="$(awk -F= '/^TIMEOUT=/{print $2; exit}' "$_hdr")"
        _h_path="$(awk '/^PATH=/{sub(/^PATH=/,""); print; exit}' "$_hdr")"
        _h_bytes="$(awk -F= '/^BYTES=/{print $2; exit}' "$_hdr")"
        _h_sha="$(awk -F= '/^SHA256=/{print $2; exit}' "$_hdr")"
        if [ -n "$_h_act" ] || [ -n "$_h_to" ]; then
            [ -n "$_h_act" ] && _action="$_h_act"
            case "$_h_to" in
                ''|*[!0-9]*) ;;
                *) [ "$_h_to" -gt 0 ] && _cmd_timeout="$_h_to" ;;
            esac
            _xfer_path="$_h_path"
            _xfer_bytes="$_h_bytes"
            _xfer_sha="$_h_sha"
            tail -n +$((_sep_line + 1)) "$_cmd_pt" > "$_cmd_body"
        else
            cp "$_cmd_pt" "$_cmd_body"
        fi
        rm -f "$_hdr"
    else
        cp "$_cmd_pt" "$_cmd_body"
    fi

    # --- Handle PUSH (agent -> target binary file upload) ---
    if [ "$_action" = "PUSH" ]; then
        _dest="$(resolve_path "$_xfer_path")"
        echo ""
        echo "[ai0 #${AI0_SEQ}] PUSH -> ${_dest} (${_xfer_bytes:-?} bytes, sha256=${_xfer_sha})"
        _ap_rc=0
        prompt_approval || _ap_rc=$?
        if [ "$_ap_rc" -eq 2 ]; then
            _end_pt="${AI0_TMP}/end_pt"
            printf 'TYPE=END\nEXIT=130\nTIMED_OUT=0\nCWD=%s\n---\n[ai0] session terminated by user\n' "$AI0_CWD" > "$_end_pt"
            send_frame "$AI0_SEQ" 0 "$_end_pt" 2 10 || true
            AI0_CLOSED=1
            exit 0
        elif [ "$_ap_rc" -ne 0 ]; then
            echo "[ai0] Upload rejected."
            _end_pt="${AI0_TMP}/end_pt"
            printf 'TYPE=END\nEXIT=126\nTIMED_OUT=0\nCWD=%s\n---\n[ai0] upload rejected by target user\n' "$AI0_CWD" > "$_end_pt"
            send_frame "$AI0_SEQ" 0 "$_end_pt" 6 45 || true
            AI0_SEQ=$((AI0_SEQ + 1))
            continue
        fi

        # Tell agent we are ready to receive file payload
        _ready_pt="${AI0_TMP}/ready_pt"
        printf 'TYPE=READY\n---\n' > "$_ready_pt"
        if ! send_frame "$AI0_SEQ" 0 "$_ready_pt" 4 30; then
            echo "[ai0] WARNING: failed to send READY for push #${AI0_SEQ}" >&2
            AI0_SEQ=$((AI0_SEQ + 1))
            continue
        fi
        AI0_CHUNK=1

        _fdir="file-push-${AI0_SEQ}"
        _fch="$(channel_id "$_fdir" 0)"
        _fenv="${AI0_TMP}/push_env"
        _fraw="${AI0_TMP}/push_raw"
        _got_file=0
        _ptries=0
        while [ "$_ptries" -lt 4 ]; do
            if relay_get_file "$_fch" "$_fenv" "$_cmd_timeout"; then
                if ai0_open_file "$_fdir" 0 "$_fenv" "$_fraw"; then
                    _got_file=1
                    break
                fi
            fi
            _ptries=$((_ptries + 1))
        done

        _end_pt="${AI0_TMP}/end_pt"
        if [ "$_got_file" -ne 1 ]; then
            printf 'TYPE=END\nEXIT=1\nTIMED_OUT=0\nCWD=%s\n---\n[ai0] failed to receive or decrypt uploaded file\n' "$AI0_CWD" > "$_end_pt"
        else
            _got_sha="$(sha256_file "$_fraw")"
            _got_bytes="$(file_size "$_fraw")"
            if [ -n "$_xfer_sha" ] && [ "$_got_sha" != "$_xfer_sha" ]; then
                rm -f "$_fraw"
                printf 'TYPE=END\nEXIT=1\nTIMED_OUT=0\nCWD=%s\n---\n[ai0] sha256 mismatch: expected=%s got=%s\n' "$AI0_CWD" "$_xfer_sha" "$_got_sha" > "$_end_pt"
            else
                _parent_dir="$(dirname "$_dest")"
                if mkdir -p "$_parent_dir" 2>/dev/null && mv -f "$_fraw" "$_dest" 2>/dev/null; then
                    echo "[ai0] Saved ${_dest} (${_got_bytes} bytes, sha256=${_got_sha})"
                    printf 'TYPE=END\nEXIT=0\nTIMED_OUT=0\nCWD=%s\n---\nPUSHED=%s\nBYTES=%s\nSHA256=%s\n' "$AI0_CWD" "$_dest" "$_got_bytes" "$_got_sha" > "$_end_pt"
                else
                    rm -f "$_fraw"
                    printf 'TYPE=END\nEXIT=1\nTIMED_OUT=0\nCWD=%s\n---\n[ai0] failed to write destination %s\n' "$AI0_CWD" "$_dest" > "$_end_pt"
                fi
            fi
        fi
        rm -f "$_fenv" "$_fraw"
        send_frame "$AI0_SEQ" "$AI0_CHUNK" "$_end_pt" 6 45 || true
        AI0_IN_CMD=0
        AI0_SEQ=$((AI0_SEQ + 1))
        continue
    fi

    # --- Handle PULL (target -> agent binary file download) ---
    if [ "$_action" = "PULL" ]; then
        _src="$(resolve_path "$_xfer_path")"
        echo ""
        echo "[ai0 #${AI0_SEQ}] PULL <- ${_src}"
        _ap_rc=0
        prompt_approval || _ap_rc=$?
        if [ "$_ap_rc" -eq 2 ]; then
            _end_pt="${AI0_TMP}/end_pt"
            printf 'TYPE=END\nEXIT=130\nTIMED_OUT=0\nCWD=%s\n---\n[ai0] session terminated by user\n' "$AI0_CWD" > "$_end_pt"
            send_frame "$AI0_SEQ" 0 "$_end_pt" 2 10 || true
            AI0_CLOSED=1
            exit 0
        elif [ "$_ap_rc" -ne 0 ]; then
            echo "[ai0] Download rejected."
            _end_pt="${AI0_TMP}/end_pt"
            printf 'TYPE=END\nEXIT=126\nTIMED_OUT=0\nCWD=%s\n---\n[ai0] download rejected by target user\n' "$AI0_CWD" > "$_end_pt"
            send_frame "$AI0_SEQ" 0 "$_end_pt" 6 45 || true
            AI0_SEQ=$((AI0_SEQ + 1))
            continue
        fi

        if [ ! -f "$_src" ] || [ ! -r "$_src" ]; then
            _end_pt="${AI0_TMP}/end_pt"
            printf 'TYPE=END\nEXIT=1\nTIMED_OUT=0\nCWD=%s\n---\n[ai0] file not readable: %s\n' "$AI0_CWD" "$_src" > "$_end_pt"
            send_frame "$AI0_SEQ" 0 "$_end_pt" 6 45 || true
            AI0_SEQ=$((AI0_SEQ + 1))
            continue
        fi

        _src_bytes="$(file_size "$_src")"
        _src_sha="$(sha256_file "$_src")"
        _meta_pt="${AI0_TMP}/meta_pt"
        printf 'TYPE=FILE\nBYTES=%s\nSHA256=%s\nCWD=%s\n---\n' "$_src_bytes" "$_src_sha" "$AI0_CWD" > "$_meta_pt"
        if send_frame "$AI0_SEQ" 0 "$_meta_pt" 4 30; then
            _fdir="file-pull-${AI0_SEQ}"
            _fch="$(channel_id "$_fdir" 0)"
            _fenv="${AI0_TMP}/pull_env"
            ai0_seal_file "$_fdir" 0 "$_src" "$_fenv"
            _st=0
            while [ "$_st" -lt 6 ]; do
                if relay_post_file "$_fch" "$_fenv" "$_cmd_timeout"; then
                    echo "[ai0] Sent ${_src} (${_src_bytes} bytes, sha256=${_src_sha})"
                    break
                fi
                _st=$((_st + 1))
            done
            rm -f "$_fenv"
        fi
        AI0_IN_CMD=0
        AI0_SEQ=$((AI0_SEQ + 1))
        continue
    fi

    # --- Handle EXEC (shell command with live streaming & timeout) ---
    _cmd="$(cat "$_cmd_body")"
    if [ "$_cmd" = "__AI0_CLOSE__" ]; then
        echo "[ai0] Session closed cleanly by agent."
        AI0_CLOSED=1
        exit 0
    fi

    echo ""
    echo "[ai0 #${AI0_SEQ}] (${AI0_CWD}) (timeout=${_cmd_timeout}s) \$ ${_cmd}"

    _run_it=1
    _ap_rc=0
    prompt_approval || _ap_rc=$?
    if [ "$_ap_rc" -eq 2 ]; then
        _end_pt="${AI0_TMP}/end_pt"
        printf 'TYPE=END\nEXIT=130\nTIMED_OUT=0\nCWD=%s\n---\n[ai0] session terminated by user\n' "$AI0_CWD" > "$_end_pt"
        send_frame "$AI0_SEQ" 0 "$_end_pt" 2 10 || true
        echo "[ai0] Disconnected by user."
        AI0_CLOSED=1
        exit 0
    elif [ "$_ap_rc" -ne 0 ]; then
        _run_it=0
    fi

    _out_raw="${AI0_TMP}/out_raw"
    _chunk_data="${AI0_TMP}/chunk_data"
    _frame_pt="${AI0_TMP}/frame_pt"
    _pwd_file="${AI0_TMP}/next_cwd"
    _rc_file="${AI0_TMP}/cmd_rc"
    _run_script="${AI0_TMP}/run_cmd.sh"
    : > "$_out_raw"
    rm -f "$_pwd_file" "$_rc_file" "$_chunk_data" "$_frame_pt" "$_run_script"

    _rc=0
    _timed_out=0
    _sent_bytes=0

    if [ "$_run_it" -eq 1 ]; then
        _run_shell="/bin/sh"
        command -v bash >/dev/null 2>&1 && _run_shell="bash"

        {
            printf 'unset AI0_SID AI0_KEY AI0_ENC_KEY AI0_MAC_KEY AI0_RELAY AI0_FALLBACK AI0_AUTO AI0_BG AI0_KEEP_OPEN\n'
            printf 'cd %s 2>/dev/null || true\n' "'$(printf '%s' "$AI0_CWD" | sed "s/'/'\\\\''/g")'"
            cat "$_cmd_body"
            printf '\n__ai0_rc=$?\n'
            printf 'pwd > %s\n' "'$(printf '%s' "$_pwd_file" | sed "s/'/'\\\\''/g")'"
            # shellcheck disable=SC2016
            printf 'printf "%%d" "$__ai0_rc" > %s\n' "'$(printf '%s' "$_rc_file" | sed "s/'/'\\\\''/g")'"
            # shellcheck disable=SC2016
            printf 'exit "$__ai0_rc"\n'
        } > "$_run_script"

        if command -v setsid >/dev/null 2>&1; then
            setsid "$_run_shell" "$_run_script" > "$_out_raw" 2>&1 < /dev/null &
        else
            "$_run_shell" "$_run_script" > "$_out_raw" 2>&1 < /dev/null &
        fi
        AI0_CHILD_PID=$!

        _cmd_start="$(date +%s)"
        _last_flush="$_cmd_start"

        while kill -0 "$AI0_CHILD_PID" 2>/dev/null; do
            sleep "$AI0_TICK" 2>/dev/null || sleep 1
            if ! kill -0 "$AI0_CHILD_PID" 2>/dev/null || [ -s "$_rc_file" ]; then
                break
            fi

            _cur_size="$(file_size "$_out_raw")"
            _now_t="$(date +%s)"
            _delta=$((_cur_size - _sent_bytes))

            if [ "$_delta" -gt 0 ] && { [ $((_now_t - _last_flush)) -ge 1 ] || [ "$_delta" -ge "$AI0_FLUSH_BYTES" ]; }; then
                tail -c +$((_sent_bytes + 1)) "$_out_raw" | head -c "$_delta" > "$_chunk_data"
                _actual="$(file_size "$_chunk_data")"
                if [ "$_actual" -gt 0 ]; then
                    printf 'TYPE=CHUNK\n---\n' > "$_frame_pt"
                    cat "$_chunk_data" >> "$_frame_pt"
                    # Short bounded send (1 try x 8s) so timeout enforcement stays tight;
                    # if a mid-stream send fails, unsent bytes flush on next tick or END frame.
                    if send_frame "$AI0_SEQ" "$AI0_CHUNK" "$_frame_pt" 1 8; then
                        cat "$_chunk_data"
                        AI0_CHUNK=$((AI0_CHUNK + 1))
                        _sent_bytes=$((_sent_bytes + _actual))
                        _last_flush="$_now_t"
                    fi
                fi
            fi

            _now_t="$(date +%s)"
            if [ $((_now_t - _cmd_start)) -ge "$_cmd_timeout" ]; then
                _timed_out=1
                _rc=124
                kill_child_tree "$AI0_CHILD_PID"
                break
            fi
        done

        set +e
        wait "$AI0_CHILD_PID" 2>/dev/null
        _wait_rc=$?
        set -e
        AI0_CHILD_PID=""

        if [ "$_timed_out" -eq 0 ]; then
            if [ -s "$_rc_file" ]; then
                _rc="$(cat "$_rc_file")"
            else
                _rc="$_wait_rc"
            fi
            if [ -s "$_pwd_file" ]; then
                _next_cwd="$(cat "$_pwd_file")"
                [ -d "$_next_cwd" ] && AI0_CWD="$_next_cwd"
            fi
        fi

        _final_size="$(file_size "$_out_raw")"
        _rem=$((_final_size - _sent_bytes))
        : > "$_chunk_data"
        if [ "$_rem" -gt 0 ]; then
            tail -c +$((_sent_bytes + 1)) "$_out_raw" > "$_chunk_data"
            cat "$_chunk_data"
        fi
        if [ "$_timed_out" -eq 1 ]; then
            echo "[ai0] Command timed out after ${_cmd_timeout}s."
            printf '\n[ai0] command timed out after %ss\n' "$_cmd_timeout" >> "$_chunk_data"
        fi
    else
        echo "[ai0] Command rejected."
        printf '[ai0] command rejected by target user\n' > "$_chunk_data"
        _rc=126
    fi

    printf 'TYPE=END\nEXIT=%s\nTIMED_OUT=%s\nCWD=%s\n---\n' "$_rc" "$_timed_out" "$AI0_CWD" > "$_frame_pt"
    cat "$_chunk_data" >> "$_frame_pt"

    if ! send_frame "$AI0_SEQ" "$AI0_CHUNK" "$_frame_pt" 6 45; then
        echo "[ai0] WARNING: failed to deliver final result for seq #${AI0_SEQ}" >&2
    fi

    AI0_IN_CMD=0
    AI0_SEQ=$((AI0_SEQ + 1))
done
}

can_close_parent_terminal() {
    [ "${AI0_KEEP_OPEN:-0}" = "0" ] || return 1
    [ -t 1 ] || return 1
    [ -n "${PPID:-}" ] || return 1
    _cp_comm="$(ps -p "$PPID" -o comm= 2>/dev/null | sed 's#.*/##; s/^-//')"
    case "$_cp_comm" in
        bash|zsh|fish|sh|dash|ksh|tcsh|csh|ash) ;;
        *) return 1 ;;
    esac
    _cp_args="$(ps -p "$PPID" -o args= 2>/dev/null || true)"
    _cp_first=1
    for _cp_tok in $_cp_args; do
        if [ "$_cp_first" -eq 1 ]; then
            _cp_first=0
            continue
        fi
        case "$_cp_tok" in
            -c) return 1 ;;
            -*) ;;
            *) return 1 ;;
        esac
    done
    return 0
}

# --- Entrypoint: detach cleanly in background by default, or run in foreground with --fg ---
if [ "$AI0_BG" = "1" ]; then
    _short="$(printf '%s' "$AI0_SID" | cut -c1-8)"
    _base="${AI0_TMPBASE}/ai0-${_short}"
    AI0_LOGFILE="${_base}.log"
    AI0_PIDFILE="${_base}.pid"
    umask 077
    : > "$AI0_LOGFILE"
    chmod 600 "$AI0_LOGFILE" 2>/dev/null || true

    # Ignore SIGHUP BEFORE fork so the background subshell inherits SIG_IGN atomically
    # even if the launching terminal closes immediately after fork.
    trap '' HUP
    (
        trap '' HUP
        ai0_run
    ) </dev/null >>"$AI0_LOGFILE" 2>&1 &
    _bg_pid=$!
    if kill -0 "$_bg_pid" 2>/dev/null; then
        printf '%s\n' "$_bg_pid" > "$AI0_PIDFILE"
        chmod 600 "$AI0_PIDFILE" 2>/dev/null || true
    fi

    if can_close_parent_terminal; then
        echo "[ai0] Running in background (PID=${_bg_pid}) — closing terminal."
        echo "[ai0] Ephemeral session: stops on agent close, idle (${AI0_MAX_IDLE}s), reboot, or: kill ${_bg_pid}"
        echo "[ai0] Live log: tail -f ${AI0_LOGFILE}"
        kill -HUP "$PPID" 2>/dev/null || true
    else
        echo "[ai0] Running in background (PID=${_bg_pid}) — safe to close this terminal."
        echo "[ai0] Ephemeral session: stops on agent close, idle (${AI0_MAX_IDLE}s), reboot, or: kill ${_bg_pid}"
        echo "[ai0] Live log: tail -f ${AI0_LOGFILE}"
    fi
    exit 0
else
    ai0_run
fi
