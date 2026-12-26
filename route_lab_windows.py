#!/usr/bin/env python3
"""Windows operator for the opt-in SERMAKE comparison. Requires saved, pinned PuTTY sessions."""
import argparse
import contextlib
import csv
import datetime
import errno
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import time
import route_lab as lab

SAMPLE = "https://www.python.org/ftp/python/3.12.8/Python-3.12.8.tar.xz"
INSTAGRAM = "https://www.instagram.com/"
TRACE = "https://www.cloudflare.com/cdn-cgi/trace"


def resolve(name, addr):
    actual = {t[-1][0] for t in socket.getaddrinfo(name, 443, type=socket.SOCK_STREAM)}
    lab.require(actual == {addr}, "DNS must already point directly to the intended IPv4")


def call(cfg, role, plan, action):
    target = cfg[role]
    lab.require(re.fullmatch(r"SHA256:[+/0-9A-Za-z]{43}", target["pin"]), "missing host pin")
    src = Path(lab.__file__).read_text(encoding="utf-8")
    args = dict(role=role, plan=plan, name=target.get("name", ""), ip=target["ip"],
                cert_dir=target.get("cert_dir", ""), other=cfg["ir" if role == "de" else "de"]["ip"])
    cmd = ["plink.exe", "-batch", "-noshare", "-load", target["session"], "-l", "root",
           "-hostkey", target["pin"], "-a", "-x", "-T", "python3 -B -"]
    # No credential or client ID is placed in a process argument or a shell log.
    body = "source=" + repr(src) + "\nexec(source)\nexecute(" + repr(action) + "," + repr(args) + ",source)\n"
    result = subprocess.run(cmd, input=body.encode(), capture_output=True, timeout=50)
    lab.require(result.returncode == 0 and b"LAB-OK" in result.stdout, role + " " + action + " failed")


@contextlib.contextmanager
def isolated(cfg, plan):
    ids = set(plan["ids"])
    roles = []
    if ids & {1, 2, 3, 4, 5, 6}:
        roles.append("de")
    if ids & {5, 6, 7, 8}:
        roles.append("ir")
    for role in roles:
        if set(lab.sets(role, ids)) - {1, 2}:
            resolve(cfg[role]["name"], cfg[role]["ip"])
        call(cfg, role, plan, "check")
    with contextlib.ExitStack() as stack:
        for role in roles:
            stack.callback(call, cfg, role, plan, "stop")
            call(cfg, role, plan, "start")
        yield


def loopback_port():
    # Windows can reserve different port ranges for UDP and TCP. V2Fly needs both.
    for attempt in range(32):
        candidate = 0 if attempt == 0 else 49152 + secrets.randbelow(16384)
        try:
            with socket.socket() as tcp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                tcp.bind(("127.0.0.1", candidate))
                address = tcp.getsockname()
                udp.bind(address)
                return address[1]
        except OSError as exc:
            if (exc.errno not in (errno.EADDRINUSE, errno.EACCES)
                    and getattr(exc, "winerror", None) not in (10013, 10048)):
                raise
    raise RuntimeError("No available local TCP/UDP port for V2Fly")


@contextlib.contextmanager
def client(binary, outbound):
    port = loopback_port()
    config = dict(log=dict(loglevel="none", access="none", error="none"),
                  inbounds=[dict(listen="127.0.0.1", port=port, protocol="socks",
                                 settings=dict(udp=True, auth="noauth"))], outbounds=[outbound])
    proc = subprocess.Popen([str(binary), "run", "-format=json"], stdin=subprocess.PIPE,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=binary.parent)
    try:
        proc.stdin.write(json.dumps(config).encode())
        proc.stdin.close()
        time.sleep(1)
        lab.require(proc.poll() is None, "V2Fly could not start")
        yield port
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.wait(timeout=6)


def https(port, url, timeout):
    opts = ["curl.exe", "-q", "--location", "--max-redirs", "4", "--proto-redir", "=https",
            "--noproxy", "", "--proxy", "socks5h://127.0.0.1:" + str(port), "--connect-timeout",
            "9", "--max-time", str(timeout), "--max-filesize", "29000000", "-sS", "--proto", "=https"]
    if url != TRACE:
        opts += ["-o", "NUL", "-w", "%{http_code} %{size_download} %{time_total} %{ssl_verify_result}"]
    p = subprocess.run(opts + [url], capture_output=True, timeout=timeout + 4)
    lab.require(p.returncode == 0, "curl error " + str(p.returncode))
    if url == TRACE:
        fields = dict(x.split("=", 1) for x in p.stdout.decode().splitlines() if "=" in x)
        return fields["warp"], str(ipaddress.ip_address(fields["ip"]))
    code, length, elapsed, ssl = p.stdout.decode().split()
    lab.require(code == "200" and ssl == "0" and int(length) > 1024, "HTTP error")
    if url == SAMPLE:
        lab.require(int(length) == 20489808, "archive size changed")
    return float(elapsed)


def measure(cfg, binary, plan, i):
    row = {"route": i, "utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")}
    role = "ir" if i >= 5 else "de"
    t = cfg[role]
    if i >= 3:
        resolve(t["name"], t["ip"])
    with client(binary, lab.outbound(i, plan, t["ip"], t.get("name"))) as port:
        warp, exit_ip = https(port, TRACE, 18)
        server = {cfg["de"]["ip"], *cfg["de"].get("egress", [])}
        ok = (warp in {"on", "plus"} and exit_ip not in server and exit_ip != cfg["ir"]["ip"]
              if i >= 7 else warp == "off" and exit_ip in server)
        lab.require(ok, "unexpected egress")
        row["warp"] = warp
        row["instagram_before_s"] = https(port, INSTAGRAM, 24)
        row["archive_s"] = https(port, SAMPLE, 100)
        row["instagram_after_s"] = https(port, INSTAGRAM, 24)
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("settings", type=Path, help="Local private JSON settings outside the repository")
    parser.add_argument("--out", type=Path, required=True)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--ids", type=int, nargs="+", choices=list(lab.MATRIX), default=list(lab.MATRIX))
    group.add_argument("--test-routes", action="store_true", help="only temporary profiles 1, 3, 5 and 7")
    parser.add_argument("--accept-plain-test", action="store_true")
    args = parser.parse_args()
    if args.test_routes:
        args.ids = [1, 3, 5, 7]
    if any(not lab.MATRIX[i][1] for i in args.ids) and not args.accept_plain_test:
        parser.error("Plain VLESS exposes a temporary identifier. Explicit consent required.")
    settings = json.loads(args.settings.read_text(encoding="utf-8-sig"))
    binary = Path(settings["v2ray"]).resolve(strict=True)
    lab.require(hashlib.sha256(binary.read_bytes()).hexdigest() == settings["sha256"], "binary checksum")
    plan = lab.make_plan(args.ids)
    with args.out.open("x", encoding="utf-8", newline="") as f, isolated(settings, plan):
        writer = csv.DictWriter(f, fieldnames=["route", "utc", "warp", "instagram_before_s",
                                             "archive_s", "instagram_after_s", "error"])
        writer.writeheader()
        deadline = time.monotonic() + lab.LIFETIME - 200
        failed = 0
        for n in args.ids:
            lab.require(time.monotonic() < deadline, "rerun remaining routes in a new session")
            try:
                result = measure(settings, binary, plan, n)
            except Exception as exc:
                result = {"route": n, "error": type(exc).__name__}
                failed += 1
            writer.writerow(result)
            f.flush()
            print(n, "failed" if "error" in result else "ok", flush=True)
    return int(bool(failed))


if __name__ == "__main__":
    sys.exit(main())
