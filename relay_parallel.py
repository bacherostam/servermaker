#!/usr/bin/env python3
"""Optional loopback distributor for the pre-provisioned two-host relay."""
from collections import deque
import ipaddress
import json
import os
from pathlib import Path
import selectors
import socket
import subprocess
import sys
import time

MAX_RATE = 16 * 1024
DAILY = 12 * 1024 * 1024
CHUNK = 65536
MAX_SMALL = 256
OVERHEAD = 128
REPORT = Path("/run/sermake-parallel/counts.json")
LEDGER = Path("/var/lib/sermake-parallel/quota.json")
ORIGINAL = "127.0.0.1:30274"
PARALLEL = "127.0.0.1:30277"


def durable(path, record):
    tmp = path.with_suffix(".tmp")
    with tmp.open("w") as out:
        json.dump(record, out)
        out.flush()
        os.fsync(out.fileno())
    tmp.replace(path)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Budget:
    """Precharge blocks before use so restarting cannot refund the daily budget."""
    def __init__(self, path=LEDGER, seed=None):
        self.path = path
        self.credit = 0
        self.used = 0
        self.bucket = MAX_RATE
        self.recent = deque()
        self.reserved = 0
        self.remaining = 0
        self.day = -1
        initial = path if path.exists() else seed
        if initial is not None:
            obj = json.loads(initial.read_text())
            self.day = int(obj["day"])
            self.reserved = int(obj["reserved"])
            if not (0 <= self.reserved <= DAILY and self.day >= 0):
                raise ValueError("Invalid copy budget")

    def eligible(self, size, now):
        if not 0 < size <= MAX_SMALL:
            return False
        charge = size + OVERHEAD
        while self.recent and self.recent[0][0] <= now - 1:
            self.bucket += self.recent.popleft()[1]
        if self.credit < charge or self.bucket < charge:
            return False
        today = int(time.time() // 86400)
        if today < self.day:
            return False
        if today > self.day:
            self.reserved = self.remaining = 0
            self.day = today
        if self.remaining < charge:
            amount = min(CHUNK, DAILY - self.reserved)
            if not amount:
                return False
            durable(self.path, {"day": self.day, "reserved": self.reserved + amount})
            self.remaining += amount
            self.reserved += amount
        self.recent.append((now, charge))
        self.credit -= charge
        self.bucket -= charge
        self.used += charge
        self.remaining -= charge
        return True

    def observe(self, size):
        self.credit = min(MAX_RATE, self.credit + size / 10)


class Policy:
    """Keep long messages on the first lane. Alternate short groups between the lanes."""
    def __init__(self):
        self.group = 0
        self.previous = 0
        self.last_copy = 0

    def choose(self, size, stamp, budget):
        first = stamp - self.previous >= 0.015
        self.previous = stamp
        if size > MAX_SMALL:
            return 0, False
        lane = (self.group // 4) % 2
        self.group = (self.group + 1) % 8
        copy = (first or stamp - self.last_copy >= 0.045) and budget.eligible(size, stamp)
        if copy:
            self.last_copy = stamp
        return lane, copy


def local(bind, target):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setblocking(False)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1048576)
    sock.bind(("127.0.0.1", bind))
    sock.connect(("127.0.0.1", target))
    return sock


def notify(msg):
    target = os.environ["NOTIFY_SOCKET"]
    if target.startswith("@"):
        target = "\0" + target[1:]
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
        sock.sendto(msg, target)


def run_command(*args):
    return subprocess.check_output(args, timeout=6, stderr=subprocess.DEVNULL,
                                   env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"}).decode().strip()


def endpoint(enable):
    """Privileged systemd hook. Only the dedicated peer and two local endpoints are valid."""
    if os.geteuid() != 0:
        raise PermissionError()
    wg = "/usr/bin/wg"
    row, = run_command(wg, "show", "sm-pair", "endpoints").splitlines()
    key, current = row.split()
    if current not in (ORIGINAL, PARALLEL):
        raise RuntimeError("Unexpected peer endpoint")
    if enable:
        allowed, = run_command(wg, "show", "sm-pair", "allowed-ips").splitlines()
        peer, addr = allowed.split()
        host = ipaddress.IPv4Network(addr)
        if (peer != key or host.prefixlen != 32 or not any(host.subnet_of(ipaddress.IPv4Network(net))
                for net in ("10.0.0.0/8", "192.168.0.0/16", "172.16.0.0/12"))
                or run_command(wg, "show", "sm-pair", "listen-port") != "30273"):
            raise RuntimeError("Unexpected carrier")
        for port in ("30274", "30275", "30276", "30277"):
            for _ in range(15):
                listeners = run_command("/usr/bin/ss", "-Huan", "sport", "=", port).splitlines()
                if listeners:
                    break
                time.sleep(0.2)
            if len(listeners) != 1 or ("127.0.0.1:" + port) not in listeners[0].split():
                raise RuntimeError("Missing private socket")
    wanted = PARALLEL if enable else ORIGINAL
    if current != wanted:
        run_command(wg, "set", "sm-pair", "peer", key, "endpoint", wanted)


def distribute():
    if os.geteuid() == 0:
        raise PermissionError()
    mux = selectors.DefaultSelector()
    device = local(30277, 30273)
    lanes = (local(30278, 30275), local(30279, 30276))
    for k, s in enumerate((device, *lanes)):
        mux.register(s, selectors.EVENT_READ, k)
    start = time.monotonic()
    budget = Budget(seed=Path(__file__).with_name("initial.json"))
    stats = dict(up=0, down1=0, down2=0, duplicated=0, copies=0, peak=0)
    saved = 0
    policy = Policy()
    pending_since = None
    unanswered = 0
    notify(b"READY=1")
    while True:
        now = time.monotonic()
        if now - saved >= 2:
            if pending_since is not None and unanswered >= 12 and now - pending_since > 18:
                raise RuntimeError("No return traffic")
            tmp = REPORT.with_suffix(".tmp")
            tmp.write_text(json.dumps(dict(stats, seconds=int(now-start), charged=budget.used,
                                           day=budget.day, reserved=budget.reserved)))
            tmp.replace(REPORT)
            notify(b"WATCHDOG=1")
            saved = now
        for key, _ in mux.select(timeout=0.4):
            try:
                datagram = key.fileobj.recv(65535)
            except BlockingIOError:
                continue
            n = len(datagram)
            if not 0 < n <= 2048:
                continue
            if key.data == 0:
                stamp = time.monotonic()
                budget.observe(n)
                lane, copy = policy.choose(n, stamp, budget)
                lanes[lane].send(datagram)
                stats["up"] += n
                if copy:
                    lanes[1-lane].send(datagram)
                    stats["duplicated"] += n
                    stats["copies"] += 1
                    stats["peak"] = max(stats["peak"], MAX_RATE - budget.bucket)
                if pending_since is None:
                    pending_since = stamp
                unanswered += 1
            else:
                device.send(datagram)
                stats["down" + str(key.data)] += n
                budget.observe(n)
                pending_since = None
                unanswered = 0


if __name__ == "__main__":
    operation, = sys.argv[1:]
    if operation == "run":
        distribute()
    elif operation in ("activate", "reset"):
        endpoint(operation == "activate")
    else:
        raise SystemExit(2)
