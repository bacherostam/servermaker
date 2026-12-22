#!/usr/bin/env python3
"""Refresh the isolated relay's signed certificate and country allocations.

Installed only on a provisioned pair. The web daemon never invokes this job.
"""
import contextlib
import fcntl
import http.client
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import time

import relay_policy as policy

BASE = Path("/etc/sermake-split")
BIN = Path("/opt/sermake-relay")
PUBLISH = BIN / "publish"
DE = Path("/etc/sermake-relay/xray.json")
IR = BASE / "xray.json"


def check(ok):
    if not ok:
        raise ValueError("Unexpected isolated relay state")


def command(*args, timeout=45):
    return subprocess.run(args, check=True, capture_output=True, timeout=timeout).stdout


def save(path, data, mode=0o600):
    fd, temp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temp, mode)
        os.replace(temp, path)
    finally:
        Path(temp).unlink(missing_ok=True)


def reload_file(unit, path, data):
    old = path.read_bytes()
    if old == data:
        return
    command("systemctl", "is-active", unit)
    action = "reload" if unit == "sermake-warp-full" else "restart"
    save(path, data)
    try:
        command("systemctl", action, unit)
        time.sleep(1)
        command("systemctl", "is-active", unit)
    except Exception:
        save(path, old)
        command("systemctl", action, unit)
        raise


def active_ranges(cfg, entry):
    rules = cfg["routing"]["rules"]
    record = rules[2 if entry else 1]
    check(record["outboundTag"] == ("direct-ir" if entry else "reject"))
    return record["ip"]


def update_ranges(path, ranges, entry):
    cfg = json.loads(path.read_bytes())
    previous = active_ranges(cfg, entry)
    check(policy.validate_ranges(ranges, previous) == ranges)
    if previous != ranges:
        if not entry:
            block = cfg["outbounds"][0]["settings"]["finalRules"][0]
            check(block["action"] == "block" and block["ip"][-len(previous):] == previous)
            block["ip"][-len(previous):] = ranges
        previous[:] = ranges
        data = json.dumps(cfg).encode()
        check(len(data) < 800000)
        with tempfile.TemporaryDirectory(dir=BASE) as folder:
            candidate = Path(folder) / "candidate.json"
            candidate.write_bytes(data)
            command("env", "XRAY_LOCATION_ASSET=" + str(BIN), str(BIN / "xray"), "run",
                    "-test", "-config", str(candidate))
        unit = "sermake-split-core" if entry else "sermake-relay-core"
        if not entry and cfg["outbounds"][0]["tag"] == "warp-only":
            unit = "sermake-warp-full"
        reload_file(unit, path, data)
    save(BASE / "ranges.json", json.dumps(ranges).encode())


def publish():
    command(sys.executable, "-B", str(BASE / "relay_issue.py"), timeout=220)
    baseline = json.loads((BASE / "baseline.json").read_bytes())
    current = active_ranges(json.loads(DE.read_bytes()), False)
    response = command("curl", "-q", "--proto", "=https", "--max-filesize", "2000000",
                       "--max-time", "35", "-fsS", policy.RIPE_URL)
    ranges = policy.ripe_ranges(response, baseline, current)
    update_ranges(DE, ranges, False)
    save(PUBLISH / "ranges.json", json.dumps(ranges).encode(), 0o644)


def fetch(peer, host, name):
    """Use only the configured WireGuard peer, without public DNS fallback."""
    check(name in ("chain.pem", "ranges.json"))
    with contextlib.closing(http.client.HTTPSConnection(
            host, 18443, timeout=25, context=ssl.create_default_context())) as conn:
        conn._create_connection = lambda *args, **kwargs: socket.create_connection((peer, 18443), timeout=15)
        conn.request("GET", "/sermake-internal/" + name)
        response = conn.getresponse()
        data = response.read(500001)
        check(response.status == 200 and 0 < len(data) <= 500000)
        return data


def synchronize():
    remote = json.loads(IR.read_bytes())["outbounds"][0]
    check(remote["tag"] == "to-de")
    host = remote["streamSettings"]["tlsSettings"]["serverName"]
    peer = remote["settings"]["vnext"][0]["address"]
    check(ipaddress.ip_address(peer).is_private)
    cert = fetch(peer, host, "chain.pem")
    with tempfile.TemporaryDirectory(dir=BASE) as folder:
        chain = Path(folder) / "chain.pem"
        chain.write_bytes(cert)
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(chain, BASE / "key.pem")
        command("openssl", "verify", "-purpose", "sslserver", "-verify_hostname", host,
                "-untrusted", str(chain), str(chain))
        command("openssl", "x509", "-noout", "-checkend", "86400", "-in", str(chain))
    reload_file("sermake-split-web", BASE / "chain.pem", cert)
    update_ranges(IR, json.loads(fetch(peer, host, "ranges.json")), True)


def main():
    os.umask(0o077)
    check(os.geteuid() == 0 and not BASE.is_symlink() and BASE.stat().st_mode & 0o077 == 0)
    with (BASE / "refresh.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        {"publish": publish, "sync": synchronize}[sys.argv[1]]()


if __name__ == "__main__":
    main()
