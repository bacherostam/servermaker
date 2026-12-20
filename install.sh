#!/usr/bin/env bash
# SERMAKE public bootstrap. Review the repository before running as root.
set -euo pipefail
umask 077

main() {
    local base="https://raw.githubusercontent.com/bacherostam/servermaker/main"
    local release="2.2.3"
    tmp="$(mktemp -d)"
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
    echo "  Downloading SERMAKE ..."
    curl -fsS --proto '=https' --max-time 120 "$base/servermaker.py?v=$release" -o "$tmp/servermaker.py"
    curl -fsS --proto '=https' --max-time 30 "$base/servermaker.sha256?v=$release" -o "$tmp/servermaker.sha256"
    # Same-repository checksum detects partial/mixed releases, not a compromised repository.
    python3 - "$tmp" <<'PY'
import hashlib, pathlib, re, sys
p = pathlib.Path(sys.argv[1])
source = (p / "servermaker.py").read_bytes()
expected = (p / "servermaker.sha256").read_text().split()
if not expected or not re.fullmatch(r"[a-f0-9]{64}", expected[0]) or hashlib.sha256(source).hexdigest() != expected[0]:
    sys.exit("SERMAKE checksum verification failed. Retry after the release finishes publishing.")
compile(source, "servermaker.py", "exec")
PY
    # Explicit noninteractive management operations need no terminal or input.
    if [[ "${1:-}" == "--reset" || "${1:-}" == "--uninstall" || "${1:-}" == "--check" || "${1:-}" == "--self-test" ]]; then
        "${root[@]}" env "SSH_CONNECTION=${SSH_CONNECTION:-}" "SERMAKE_CLOUDFLARE_MANUAL=${SERMAKE_CLOUDFLARE_MANUAL:-0}" python3 "$tmp/servermaker.py" "$@"
    elif [[ -t 0 ]]; then
        "${root[@]}" env "SSH_CONNECTION=${SSH_CONNECTION:-}" "SERMAKE_CLOUDFLARE_MANUAL=${SERMAKE_CLOUDFLARE_MANUAL:-0}" python3 "$tmp/servermaker.py" "$@"
    elif [[ -r /dev/tty ]] && ( : </dev/tty ) 2>/dev/null; then
        "${root[@]}" env "SSH_CONNECTION=${SSH_CONNECTION:-}" "SERMAKE_CLOUDFLARE_MANUAL=${SERMAKE_CLOUDFLARE_MANUAL:-0}" python3 "$tmp/servermaker.py" "$@" </dev/tty
    else
        echo "  An interactive SSH terminal is required." >&2
        return 1
    fi
}
# Explicit default keeps the launcher compatible with --check and other direct options.
if (( $# == 0 )); then
    set -- --install
fi
main "$@"
