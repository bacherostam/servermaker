#!/usr/bin/env python3
"""Idle-only maintenance of the single Iran-side WireGuard carrier."""
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import time

UNIT = "sermake-carrier.service"
FILE = Path("/run/sermake-link-health/state.json")
ENV = Path("/usr/local/lib/sermake-link/carrier.env")
WINDOW = 65536
MAX_GAP = 160
COOLDOWN = 1800


def read(*args):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          text=True, timeout=8, env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin"}).stdout.strip()


def busy():
    return bool(read("/usr/bin/ss", "-Hnt", "state", "established",
                     "( sport = :24443 or dport = :18443 or dport = :18444 )"))


def snapshot():
    target = re.fullmatch(r"WG_URL=wss://([0-9.]+):28473", ENV.read_text().strip())
    if not target or not ipaddress.IPv4Address(target[1]).is_global:
        return None
    rows = read("/usr/bin/ss", "-Hnti", "state", "established", "dport", "=", "28473").splitlines()
    if len(rows) != 2:
        return None
    fields = rows[0].split()
    if len(fields) != 4 or fields[3] != target[1] + ":28473":
        return None
    total = sum(map(int, read("/usr/bin/wg", "show", "sm-pair", "transfer").split()[1:]))
    values = {k: int(v) for k, v in re.findall(r"\b(bytes_sent|bytes_retrans):(\d+)", rows[1])}
    return dict(flow=hashlib.sha256(fields[2].encode()).hexdigest()[:16], total=total,
                sent=values.get("bytes_sent", 0), lost=values.get("bytes_retrans", 0),
                active=busy() or fields[:2] != ["0", "0"], time=int(time.monotonic()))


def evaluate(s, old):
    """Accumulate short samples. A busy client or changed carrier always vetoes renewal."""
    cooldown = old.get("cooldown", 0)
    same = (old.get("flow") == s["flow"] and 0 < s["time"] - old["time"] < MAX_GAP
            and all(s[k] >= old[k] for k in ("sent", "lost", "total")))
    rec = dict(s, bad=False, cooldown=cooldown, sampled=0, repeated=0)
    if not same:
        # A newly opened connection can carry an entire transfer between two timer ticks.
        if s["sent"] >= WINDOW and s["lost"] * 100 >= s["sent"] * 5:
            rec["bad"] = True
        return rec, False
    sent = s["sent"] - old["sent"] + old.get("sampled", 0)
    repeated = s["lost"] - old["lost"] + old.get("repeated", 0)
    rec.update(sampled=sent, repeated=repeated, bad=old.get("bad", False))
    if sent >= WINDOW or (sent >= 16384 and repeated * 100 >= sent * 12):
        rec.update(bad=repeated * 100 >= sent * 5, sampled=0, repeated=0)
    quiet = (not s["active"] and not old.get("active", True)
             and s["total"] - old["total"] <= 2048 and s["time"] - old["time"] >= 45)
    return rec, bool(quiet and rec["bad"] and s["time"] >= cooldown)


def confirm():
    """Corroborate historical retransmissions by probing only the configured private peer."""
    _, addr = read("/usr/bin/wg", "show", "sm-pair", "allowed-ips").split()
    route = ipaddress.IPv4Network(addr)
    if route.prefixlen != 32 or not any(route.subnet_of(ipaddress.IPv4Network(block))
            for block in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
        return False
    dst = str(route.network_address)
    row, = json.loads(read("/usr/sbin/ip", "-j", "route", "get", dst))
    if row.get("dev") != "sm-pair":
        return False
    check = subprocess.run(["/usr/bin/ping", "-n", "-I", "sm-pair", "-s", "56", "-c", "10",
                            "-i", "0.3", "-W", "2", dst], timeout=7, capture_output=True,
                           text=True, env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin"})
    if check.returncode:
        return False
    rtts = [float(t) for t in re.findall(r"time=([\d.]+)\s*ms", check.stdout)]
    return len(rtts) == 10 and sum(v >= 250 for v in rtts) >= 3


def save(record):
    tmp = FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(record))
    tmp.replace(FILE)


def main():
    old = json.loads(FILE.read_text()) if FILE.exists() else {}
    first = snapshot()
    if not first:
        return
    record, candidate = evaluate(first, old)
    save(record)
    if not candidate or busy():
        return
    if not confirm():
        save(dict(record, bad=False, sampled=0, repeated=0))
        return
    second = snapshot()
    # Ten 56-byte ICMP echoes plus tunnel overhead and a keepalive.
    if (not second or second["active"] or second["flow"] != first["flow"]
            or not 0 <= second["total"] - first["total"] <= 3072 or busy()):
        return
    save({"cooldown": second["time"] + COOLDOWN})
    subprocess.run(["/usr/bin/systemctl", "try-restart", UNIT], timeout=25, check=True)
    print("Renewed the idle SERMAKE carrier after sustained retransmissions and slow private echoes.")


if __name__ == "__main__":
    main()
