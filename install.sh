#!/usr/bin/env bash
# SERMAKE public bootstrap. Review the repository before running as root.
# All installer options, traps and variables stay in a subshell, including
# when the bootstrap is sourced by the current interactive Bash.

__sermake_install() (
    set -euo pipefail
    umask 077
    local base="https://raw.githubusercontent.com/bacherostam/servermaker/v4.1.0"
    local release="4.1.0"
    local cache_key
    cache_key="${release}-$(date +%s%N)-$$"
    local tmp
    tmp="$(mktemp -d)" || return 1
    trap 'rm -rf -- "${tmp:-}"' EXIT
    local -a root=()
    if (( EUID != 0 )); then
        command -v sudo >/dev/null || { echo "Run as root or install sudo." >&2; return 1; }
        root=(sudo)
    fi
    if ! command -v python3 >/dev/null || ! command -v curl >/dev/null; then
        echo "  Installing bootstrap dependencies ..."
        if ! "${root[@]}" apt-get update >"$tmp/bootstrap.log" 2>&1 ||
           ! "${root[@]}" apt-get install -y python3 curl ca-certificates >>"$tmp/bootstrap.log" 2>&1; then
            tail -n 40 "$tmp/bootstrap.log" >&2
            return 1
        fi
    fi
    echo "  Downloading SERMAKE 4.1.0 ..."
    curl -fsS --proto '=https' --max-time 120 "$base/servermaker.py?v=$cache_key" -o "$tmp/servermaker.py" || return "$?"
    curl -fsS --proto '=https' --max-time 30 "$base/servermaker.sha256?v=$cache_key" -o "$tmp/servermaker.sha256" || return "$?"
    # Same-repository checksum detects partial/mixed releases, not a compromised repository.
    python3 - "$tmp" "$release" <<'PY' || return "$?"
import hashlib, pathlib, re, sys
p = pathlib.Path(sys.argv[1])
source = (p / "servermaker.py").read_bytes()
expected = (p / "servermaker.sha256").read_text().split()
if not expected or not re.fullmatch(r"[a-f0-9]{64}", expected[0]) or hashlib.sha256(source).hexdigest() != expected[0]:
    sys.exit("SERMAKE checksum verification failed. Retry after the release finishes publishing.")
versions = re.findall(rb'^VERSION = "([0-9.]+)"$', source, re.MULTILINE)
if versions != [sys.argv[2].encode()]:
    sys.exit("SERMAKE bootstrap and verified source versions differ. Fetch the launcher again.")
compile(source, "servermaker.py", "exec")
print("  Verified SERMAKE " + sys.argv[2] + " SHA256 " + expected[0])
PY
    # Explicit noninteractive management operations need no terminal or input.
    if [[ "${1:-}" == "--reset" || "${1:-}" == "--uninstall" || "${1:-}" == "--check" || "${1:-}" == "--self-test" || "${1:-}" == "--mobile-diagnostics" || "${1:-}" == "--wireguard-check" || "${1:-}" == "--pair-check" || "${1:-}" == "--pair-status" || "${1:-}" == "--panels-status" || "${1:-}" == "--panels-sync" || "${1:-}" == "--certificates" || "${1:-}" == "--ios-compatibility" ]]; then
        "${root[@]}" env "SSH_CONNECTION=${SSH_CONNECTION:-}" "SERMAKE_CLOUDFLARE_MANUAL=${SERMAKE_CLOUDFLARE_MANUAL:-0}" python3 "$tmp/servermaker.py" "$@"
    elif [[ -t 0 ]]; then
        "${root[@]}" env "SSH_CONNECTION=${SSH_CONNECTION:-}" "SERMAKE_CLOUDFLARE_MANUAL=${SERMAKE_CLOUDFLARE_MANUAL:-0}" python3 "$tmp/servermaker.py" "$@"
    elif [[ -r /dev/tty ]] && ( : </dev/tty ) 2>/dev/null; then
        "${root[@]}" env "SSH_CONNECTION=${SSH_CONNECTION:-}" "SERMAKE_CLOUDFLARE_MANUAL=${SERMAKE_CLOUDFLARE_MANUAL:-0}" python3 "$tmp/servermaker.py" "$@" </dev/tty
    else
        echo "  An interactive SSH terminal is required." >&2
        return 1
    fi
)

__sermake_entry() {
    local old_host new_host result=0 refresh=0
    # Function-local positional parameters avoid touching a caller's arguments.
    if (( $# == 0 )); then set -- --install; fi
    case "${1:-}" in
        --install|--public-ip) refresh=1 ;;
    esac
    old_host="$(hostname 2>/dev/null)" || old_host=""
    # When sourced, the interactive shell's HOSTNAME may predate a prior rename.
    if [[ "${BASH_SOURCE[0]}" != "$0" && -n "${HOSTNAME:-}" ]]; then
        old_host="$HOSTNAME"
    fi
    __sermake_install "$@" || result=$?
    new_host="$(hostname 2>/dev/null)" || new_host=""
    unset -f __sermake_install __sermake_entry
    if (( result == 0 && refresh )) && [[ -t 0 && -t 1 && -n "$old_host" && -n "$new_host" && "$old_host" != "$new_host" ]]; then
        printf '\n  Hostname updated: %s. Refreshing interactive Bash ...\n' "$new_host"
        # All temporary files and management locks have already been released.
        # If sourced, this replaces the original SSH shell instead of nesting.
        exec /bin/bash -l
    fi
    return "$result"
}
__sermake_entry "$@"
