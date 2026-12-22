#!/bin/bash
# This script runs only in the dedicated WARP container's network namespace.
set -euo pipefail
umask 077
test -f /var/lib/cloudflare-warp/reg.json
nft -f - <<'END'
table inet sm_guard {
 chain output {
  type filter hook output priority -155; policy accept;
  meta skuid 63387 oifname "CloudflareWARP" counter accept
  meta skuid 63387 oifname "lo" ip daddr 127.0.0.1 tcp sport { 19478, 19479 } ct state established counter accept
  meta skuid 63387 counter reject with icmpx type admin-prohibited
 }
}
END
for family in -4 -6; do
    ip "$family" rule add pref 11710 uidrange 63387-63387 unreachable
    ip "$family" rule add pref 11700 uidrange 63387-63387 lookup 65743
done
mkdir -p /run/dbus
dbus-uuidgen --ensure
dbus-daemon --system --fork --nopidfile
warp-svc >/dev/null 2>&1 &
wpid=$!
trap 'kill "$wpid" 2>/dev/null || true' EXIT
cli() { timeout 30 warp-cli --accept-tos "$@"; }
for i in {1..25}; do
    if cli status >/dev/null 2>&1; then break; fi
    sleep 1
done
cli registration show >/dev/null 2>&1
cli mode warp+doh >/dev/null
cli connect >/dev/null
for i in {1..35}; do
    if cli status | grep -q '^Status update: Connected'; then break; fi
    sleep 1
done
cli status | grep -q '^Status update: Connected'
socat UNIX-LISTEN:/edge-sock/relay.sock,mode=0600,fork,backlog=128 TCP4:127.0.0.1:19478,connect-timeout=4 &
relay=$!
socat UNIX-LISTEN:/edge-sock/stats.sock,mode=0600,fork,backlog=8 TCP4:127.0.0.1:19479,connect-timeout=4 &
stats=$!
wait -n "$wpid" "$relay" "$stats"
