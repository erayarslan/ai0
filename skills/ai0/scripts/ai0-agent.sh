#!/bin/sh
# ai0-agent.sh — Zero-dependency streaming agent controller for ai0 E2EE sessions.
# Requires only POSIX sh + curl + openssl.
#
# Subcommands:
#   init  [--relay URL] [--repo OWNER/REPO] [--ref REF]
#   wait  <state_file> [timeout_sec]
#   exec  <state_file> <command> [timeout_sec]
#   push  <state_file> <local_file> <remote_path> [timeout_sec]
#   pull  <state_file> <remote_path> <local_file> [timeout_sec]
#   close <state_file>

set -eu

for dep in curl openssl awk fold tr wc tail sed; do
    if ! command -v "$dep" >/dev/null 2>&1; then
        echo "[ai0-agent] error: required tool '$dep' not found" >&2
        exit 1
    fi
done

sha256_str() {
    printf '%s' "$1" | openssl dgst -sha256 | awk '{print $NF}'
}

sha256_file() {
    openssl dgst -sha256 < "$1" | awk '{print $NF}'
}

file_size() {
    wc -c < "$1" | awk '{print $1}'
}

channel_id() {
    sha256_str "ai0-ch:${AI0_SID}:$1:$2" | cut -c1-24
}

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

relay_post_file() {
    _rp_ch="$1"
    _rp_file="$2"
    _rp_timeout="${3:-60}"
    _rp_proto=""
    case "$AI0_RELAY" in
        https://*) _rp_proto="--proto =https --tlsv1.2" ;;
    esac
    _rp_t0="$(date +%s)"
    # shellcheck disable=SC2086
    _rp_code="$(curl -sS $_rp_proto --max-time "$_rp_timeout" -X POST \
        -H "Content-Type: text/plain" \
        --data-binary "@${_rp_file}" \
        -o /dev/null -w '%{http_code}' \
        "${AI0_RELAY}/${_rp_ch}" 2>/dev/null || echo "000")"
    if [ "$_rp_code" = "200" ] || [ "$_rp_code" = "201" ] || [ "$_rp_code" = "204" ]; then
        return 0
    fi
    if [ $(( $(date +%s) - _rp_t0 )) -lt 2 ]; then
        sleep 2
    fi
    return 1
}

relay_get_file() {
    _rg_ch="$1"
    _rg_file="$2"
    _rg_timeout="${3:-60}"
    _rg_proto=""
    case "$AI0_RELAY" in
        https://*) _rg_proto="--proto =https --tlsv1.2" ;;
    esac
    _rg_t0="$(date +%s)"
    : > "$_rg_file"
    # shellcheck disable=SC2086
    _rg_code="$(curl -sS $_rg_proto --max-time "$_rg_timeout" \
        -o "$_rg_file" -w '%{http_code}' \
        "${AI0_RELAY}/${_rg_ch}" 2>/dev/null || echo "000")"
    if [ "$_rg_code" = "200" ] && [ -s "$_rg_file" ]; then
        return 0
    fi
    if [ $(( $(date +%s) - _rg_t0 )) -lt 2 ]; then
        sleep 2
    fi
    return 1
}

load_state() {
    _ls_sf="$1"
    [ -r "$_ls_sf" ] || { echo "[ai0-agent] error: state file not found: $_ls_sf" >&2; exit 1; }
    # shellcheck disable=SC1090
    . "$_ls_sf"
    AI0_ENC_KEY="$(sha256_str "ai0-enc:${AI0_KEY}")"
    AI0_MAC_KEY="$(sha256_str "ai0-mac:${AI0_KEY}")"
}

save_state() {
    _ss_sf="$1"
    _ss_tmp="${_ss_sf}.tmp.$$"
    umask 077
    cat > "$_ss_tmp" <<EOF
AI0_RELAY='${AI0_RELAY}'
AI0_SID='${AI0_SID}'
AI0_KEY='${AI0_KEY}'
AI0_SEQ='${AI0_SEQ}'
EOF
    chmod 600 "$_ss_tmp"
    mv -f "$_ss_tmp" "$_ss_sf"
}

# Send command envelope for current AI0_SEQ, and IMMEDIATELY persist AI0_SEQ+1
# once delivered so an interrupted/timed-out wait never desyncs future calls.
deliver_cmd_and_advance() {
    _dca_state="$1"
    _dca_pt="$2"
    _dca_seq="$AI0_SEQ"
    _dca_env="${AI0_TMP}/cmd_env"
    ai0_seal_file "cmd" "$_dca_seq" "$_dca_pt" "$_dca_env"

    _dca_ch="$(channel_id "cmd" "$_dca_seq")"
    _dca_sent=0
    _dca_deadline=$(( $(date +%s) + 60 ))
    while [ "$(date +%s)" -lt "$_dca_deadline" ]; do
        if relay_post_file "$_dca_ch" "$_dca_env" 30; then
            _dca_sent=1
            break
        fi
    done
    rm -f "$_dca_env"
    if [ "$_dca_sent" -ne 1 ]; then
        echo "[ai0-agent] error: failed to deliver seq #${_dca_seq} (target offline?)" >&2
        exit 1
    fi

    AI0_SEQ=$((_dca_seq + 1))
    save_state "$_dca_state"
    DELIVERED_SEQ="$_dca_seq"
}

recv_out_frame() {
    _rof_seq="$1"
    _rof_cidx="$2"
    _rof_deadline="$3"
    _rof_hdr="$4"
    _rof_body="$5"

    _rof_dir="out-${_rof_seq}"
    _rof_ch="$(channel_id "$_rof_dir" "$_rof_cidx")"
    _rof_env="${AI0_TMP}/out_env"
    _rof_pt="${AI0_TMP}/out_pt"

    while :; do
        _rof_rem=$(( _rof_deadline - $(date +%s) ))
        if [ "$_rof_rem" -le 0 ]; then
            return 1
        fi
        _rof_step=55
        [ "$_rof_rem" -lt "$_rof_step" ] && _rof_step="$_rof_rem"

        if ! relay_get_file "$_rof_ch" "$_rof_env" "$_rof_step"; then
            continue
        fi
        if ! ai0_open_file "$_rof_dir" "$_rof_cidx" "$_rof_env" "$_rof_pt"; then
            echo "[ai0-agent] warning: rejected tampered frame #${_rof_cidx} on seq #${_rof_seq}" >&2
            continue
        fi
        _rof_sep="$(awk '/^---$/ { print NR; exit }' "$_rof_pt")"
        if [ -z "$_rof_sep" ]; then
            echo "[ai0-agent] warning: malformed frame #${_rof_cidx} (missing separator)" >&2
            continue
        fi
        head -n $((_rof_sep - 1)) "$_rof_pt" > "$_rof_hdr"
        tail -n +$((_rof_sep + 1)) "$_rof_pt" > "$_rof_body"
        rm -f "$_rof_env" "$_rof_pt"
        return 0
    done
}

AI0_TMPBASE="${TMPDIR:-/tmp}"
AI0_TMPBASE="${AI0_TMPBASE%/}"
[ -n "$AI0_TMPBASE" ] || AI0_TMPBASE="/tmp"
AI0_TMP="$(mktemp -d "${AI0_TMPBASE}/ai0-agent.XXXXXX")"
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
    _state="${AI0_TMPBASE}/ai0-session-${_short}.env"
    save_state "$_state"

    _sh_cmd="curl -fsSL https://raw.githubusercontent.com/${_repo}/${_ref}/ai0.sh | sh"
    _ps_cmd="& ([scriptblock]::Create((irm https://raw.githubusercontent.com/${_repo}/${_ref}/ai0.ps1)))"
    if [ "$AI0_RELAY" != "https://ppng.io" ]; then
        _sh_cmd="${_sh_cmd} -s -- --relay ${AI0_RELAY}"
        _ps_cmd="${_ps_cmd} -Relay ${AI0_RELAY}"
    fi

    cat <<EOF
STATE_FILE=${_state}
RELAY=${AI0_RELAY}
SID=${AI0_SID}
TOKEN=${AI0_SID}:${AI0_KEY}

# Target PC command (Linux / macOS — prompts for hidden token, zero shell history / ps leak):
${_sh_cmd}

# Target PC command (Windows PowerShell — prompts for hidden token, zero history / argv leak):
${_ps_cmd}

# Session token (paste at the hidden prompt):
${AI0_SID}:${AI0_KEY}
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
    _cmd_timeout="${3:-60}"
    load_state "$_state"

    _cmd_pt="${AI0_TMP}/cmd_pt"
    printf 'ACTION=EXEC\nTIMEOUT=%s\n---\n%s' "$_cmd_timeout" "$_command" > "$_cmd_pt"
    deliver_cmd_and_advance "$_state" "$_cmd_pt"
    _seq="$DELIVERED_SEQ"

    _cidx=0
    _out_deadline=$(( $(date +%s) + _cmd_timeout + 120 ))
    _done=0
    _exit_code="1"
    _timed_out="0"
    _cwd=""
    _any_bytes=0
    _ends_nl=1
    _hdr_file="${AI0_TMP}/out_hdr"
    _body_file="${AI0_TMP}/out_body"

    while [ "$_done" -eq 0 ]; do
        if ! recv_out_frame "$_seq" "$_cidx" "$_out_deadline" "$_hdr_file" "$_body_file"; then
            echo "[ai0-agent] error: timed out waiting for output frame #${_cidx} of seq #${_seq}" >&2
            exit 1
        fi

        _ftype="$(awk -F= '/^TYPE=/{print $2; exit}' "$_hdr_file")"
        if [ -s "$_body_file" ]; then
            cat "$_body_file"
            _any_bytes=1
            if [ "$(tail -c 1 "$_body_file" | wc -l | awk '{print $1}')" -eq 1 ]; then
                _ends_nl=1
            else
                _ends_nl=0
            fi
        fi

        if [ "$_ftype" = "END" ]; then
            _exit_code="$(awk -F= '/^EXIT=/{print $2; exit}' "$_hdr_file")"
            _timed_out="$(awk -F= '/^TIMED_OUT=/{print $2; exit}' "$_hdr_file")"
            _cwd="$(awk '/^CWD=/{sub(/^CWD=/,""); print; exit}' "$_hdr_file")"
            [ -n "$_exit_code" ] || _exit_code="1"
            [ -n "$_timed_out" ] || _timed_out="0"
            _done=1
        elif [ "$_ftype" = "CHUNK" ]; then
            _cidx=$((_cidx + 1))
            _out_deadline=$(( $(date +%s) + _cmd_timeout + 60 ))
        else
            echo "[ai0-agent] warning: unknown frame TYPE='${_ftype}'" >&2
            _cidx=$((_cidx + 1))
        fi
    done

    if [ "$_any_bytes" -eq 1 ] && [ "$_ends_nl" -eq 0 ]; then
        printf '\n'
    fi
    printf -- '---\nEXIT=%s\nTIMED_OUT=%s\nCWD=%s\nCHUNKS=%s\n' "$_exit_code" "$_timed_out" "$_cwd" "$((_cidx + 1))"
}

cmd_push() {
    [ $# -ge 3 ] || { echo "usage: ai0-agent.sh push <state_file> <local_file> <remote_path> [timeout_sec]" >&2; exit 2; }
    _state="$1"
    _local_file="$2"
    _remote_path="$3"
    _timeout="${4:-120}"
    [ -f "$_local_file" ] && [ -r "$_local_file" ] || { echo "[ai0-agent] error: local file not readable: $_local_file" >&2; exit 1; }
    load_state "$_state"

    _bytes="$(file_size "$_local_file")"
    _sha="$(sha256_file "$_local_file")"

    _cmd_pt="${AI0_TMP}/push_cmd_pt"
    printf 'ACTION=PUSH\nPATH=%s\nBYTES=%s\nSHA256=%s\nTIMEOUT=%s\n---\n' "$_remote_path" "$_bytes" "$_sha" "$_timeout" > "$_cmd_pt"
    deliver_cmd_and_advance "$_state" "$_cmd_pt"
    _seq="$DELIVERED_SEQ"

    _hdr="${AI0_TMP}/push_hdr"
    _body="${AI0_TMP}/push_body"
    _deadline=$(( $(date +%s) + _timeout + 120 ))
    if ! recv_out_frame "$_seq" 0 "$_deadline" "$_hdr" "$_body"; then
        echo "[ai0-agent] error: timed out waiting for READY on push #${_seq}" >&2
        exit 1
    fi

    _ftype="$(awk -F= '/^TYPE=/{print $2; exit}' "$_hdr")"
    if [ "$_ftype" = "END" ]; then
        _rc="$(awk -F= '/^EXIT=/{print $2; exit}' "$_hdr")"
        _cwd="$(awk '/^CWD=/{sub(/^CWD=/,""); print; exit}' "$_hdr")"
        cat "$_body"
        printf -- '---\nEXIT=%s\nCWD=%s\n' "${_rc:-1}" "$_cwd"
        return 0
    fi
    if [ "$_ftype" != "READY" ]; then
        echo "[ai0-agent] error: unexpected frame TYPE='${_ftype}' during push" >&2
        exit 1
    fi

    # Target approved; stream encrypted raw binary file
    _fdir="file-push-${_seq}"
    _fch="$(channel_id "$_fdir" 0)"
    _fenv="${AI0_TMP}/push_file_env"
    ai0_seal_file "$_fdir" 0 "$_local_file" "$_fenv"
    _sent=0
    _st=0
    while [ "$_st" -lt 6 ]; do
        if relay_post_file "$_fch" "$_fenv" "$_timeout"; then
            _sent=1
            break
        fi
        _st=$((_st + 1))
    done
    rm -f "$_fenv"
    if [ "$_sent" -ne 1 ]; then
        echo "[ai0-agent] error: failed to upload encrypted file for seq #${_seq}" >&2
        exit 1
    fi

    _deadline=$(( $(date +%s) + 60 ))
    if ! recv_out_frame "$_seq" 1 "$_deadline" "$_hdr" "$_body"; then
        echo "[ai0-agent] error: timed out waiting for push confirmation on seq #${_seq}" >&2
        exit 1
    fi
    _rc="$(awk -F= '/^EXIT=/{print $2; exit}' "$_hdr")"
    _cwd="$(awk '/^CWD=/{sub(/^CWD=/,""); print; exit}' "$_hdr")"
    cat "$_body"
    printf -- '---\nEXIT=%s\nCWD=%s\n' "${_rc:-1}" "$_cwd"
}

cmd_pull() {
    [ $# -ge 3 ] || { echo "usage: ai0-agent.sh pull <state_file> <remote_path> <local_file> [timeout_sec]" >&2; exit 2; }
    _state="$1"
    _remote_path="$2"
    _local_file="$3"
    _timeout="${4:-120}"
    load_state "$_state"

    _cmd_pt="${AI0_TMP}/pull_cmd_pt"
    printf 'ACTION=PULL\nPATH=%s\nTIMEOUT=%s\n---\n' "$_remote_path" "$_timeout" > "$_cmd_pt"
    deliver_cmd_and_advance "$_state" "$_cmd_pt"
    _seq="$DELIVERED_SEQ"

    _hdr="${AI0_TMP}/pull_hdr"
    _body="${AI0_TMP}/pull_body"
    _deadline=$(( $(date +%s) + _timeout + 120 ))
    if ! recv_out_frame "$_seq" 0 "$_deadline" "$_hdr" "$_body"; then
        echo "[ai0-agent] error: timed out waiting for pull response on seq #${_seq}" >&2
        exit 1
    fi

    _ftype="$(awk -F= '/^TYPE=/{print $2; exit}' "$_hdr")"
    if [ "$_ftype" = "END" ]; then
        _rc="$(awk -F= '/^EXIT=/{print $2; exit}' "$_hdr")"
        _cwd="$(awk '/^CWD=/{sub(/^CWD=/,""); print; exit}' "$_hdr")"
        cat "$_body"
        printf -- '---\nEXIT=%s\nCWD=%s\n' "${_rc:-1}" "$_cwd"
        return 0
    fi
    if [ "$_ftype" != "FILE" ]; then
        echo "[ai0-agent] error: unexpected frame TYPE='${_ftype}' during pull" >&2
        exit 1
    fi

    _exp_sha="$(awk -F= '/^SHA256=/{print $2; exit}' "$_hdr")"
    _cwd="$(awk '/^CWD=/{sub(/^CWD=/,""); print; exit}' "$_hdr")"

    _fdir="file-pull-${_seq}"
    _fch="$(channel_id "$_fdir" 0)"
    _fenv="${AI0_TMP}/pull_file_env"
    _fraw="${AI0_TMP}/pull_file_raw"
    _got=0
    _pt=0
    while [ "$_pt" -lt 4 ]; do
        if relay_get_file "$_fch" "$_fenv" "$_timeout"; then
            if ai0_open_file "$_fdir" 0 "$_fenv" "$_fraw"; then
                _got=1
                break
            fi
        fi
        _pt=$((_pt + 1))
    done
    rm -f "$_fenv"
    if [ "$_got" -ne 1 ]; then
        echo "[ai0-agent] error: failed to receive or decrypt pulled file on seq #${_seq}" >&2
        exit 1
    fi

    _got_sha="$(sha256_file "$_fraw")"
    _got_bytes="$(file_size "$_fraw")"
    if [ -n "$_exp_sha" ] && [ "$_got_sha" != "$_exp_sha" ]; then
        rm -f "$_fraw"
        echo "[ai0-agent] error: sha256 mismatch: expected=${_exp_sha} got=${_got_sha}" >&2
        exit 1
    fi

    mkdir -p "$(dirname "$_local_file")"
    mv -f "$_fraw" "$_local_file"
    printf 'PULLED=%s\nBYTES=%s\nSHA256=%s\n---\nEXIT=0\nCWD=%s\n' "$_local_file" "$_got_bytes" "$_got_sha" "$_cwd"
}

cmd_close() {
    [ $# -ge 1 ] || { echo "usage: ai0-agent.sh close <state_file>" >&2; exit 2; }
    _state="$1"
    load_state "$_state"

    _cmd_pt="${AI0_TMP}/close_pt"
    printf 'ACTION=EXEC\nTIMEOUT=5\n---\n__AI0_CLOSE__' > "$_cmd_pt"
    _cmd_env="${AI0_TMP}/close_env"
    ai0_seal_file "cmd" "$AI0_SEQ" "$_cmd_pt" "$_cmd_env"
    _ch="$(channel_id "cmd" "$AI0_SEQ")"

    _closed=0
    _deadline=$(( $(date +%s) + 35 ))
    while [ "$(date +%s)" -lt "$_deadline" ]; do
        _rem=$(( _deadline - $(date +%s) ))
        _step=15
        [ "$_rem" -lt "$_step" ] && _step="$_rem"
        [ "$_step" -gt 0 ] || break
        if relay_post_file "$_ch" "$_cmd_env" "$_step"; then
            _closed=1
            break
        fi
    done
    rm -f "$_cmd_env" "$_state"
    if [ "$_closed" -eq 1 ]; then
        echo "CLOSED=1"
    else
        echo "[ai0-agent] warning: target did not acknowledge close within 35s (already exited or offline)" >&2
        echo "CLOSED=0"
    fi
}

case "${1:-}" in
    init) shift; cmd_init "$@" ;;
    wait) shift; cmd_wait "$@" ;;
    exec) shift; cmd_exec "$@" ;;
    push) shift; cmd_push "$@" ;;
    pull) shift; cmd_pull "$@" ;;
    close) shift; cmd_close "$@" ;;
    *)
        echo "Usage: ai0-agent.sh <init|wait|exec|push|pull|close> ..." >&2
        exit 2
        ;;
esac
