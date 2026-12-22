#!/usr/bin/env python3
"""Supervise the optional WARP-only exit on a pre-provisioned relay.

The application has no host network and no network administration capability.
It starts only after the two UID routing barriers and the WARP interface exist.
The loopback adapter is a separate socket proxy with an AF_UNIX upstream.
"""
import contextlib
import copy
import fcntl
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path("/opt/sermake-relay/warp-full")
PROFILE = Path("/etc/sermake-relay/xray.json")
TUNNEL = "sermake-warp-full"
CLIENT = "sermake-warp-client"
LABEL = "org.sermake.component"
UID = 63387
IFACE = "CloudflareWARP"


def check(ok):
    if not ok:
        raise RuntimeError("Isolated WARP precondition failed")


def profile(original):
    """Keep the original user, local Iranian guard and destination restrictions."""
    cfg = copy.deepcopy(original)
    check(len(cfg["inbounds"]) == 1 and len(cfg["outbounds"]) == 2)
    entry = cfg["inbounds"][0]
    check(entry["listen"] == "127.0.0.1" and entry["protocol"] == "vless"
          and entry["streamSettings"]["network"] == "ws" and entry["tag"] == "profile")
    out, block = cfg["outbounds"]
    check(out["protocol"] == "freedom" and out["tag"] in ("direct-de", "warp-only"))
    check(block["protocol"] == "blackhole" and block["tag"] == "reject")
    routes = cfg["routing"]["rules"]
    check(routes[0]["outboundTag"] == routes[1]["outboundTag"] == "reject"
          and "domain:ir" in routes[0]["domain"] and "domain:xn--mgba3a4f16a" in routes[0]["domain"])
    nets = routes[1]["ip"]
    final = out["settings"]["finalRules"][0]
    check(len(nets) >= 1000 and final["action"] == "block" and final["ip"][-len(nets):] == nets)
    check(routes[-1]["outboundTag"] == out["tag"] and out["settings"]["targetStrategy"] == "ForceIP")
    entry["port"] = 19478
    cfg["api"]["listen"] = "127.0.0.1:19479"
    cfg["dns"] = {"servers": ["https+local://1.1.1.1/dns-query",
                              "https+local://1.0.0.1/dns-query"], "queryStrategy": "UseIP"}
    out["streamSettings"] = {"sockopt": {"interface": IFACE}}
    out["tag"] = "warp-only"
    routes[-1]["outboundTag"] = "warp-only"
    check(all(r["outboundTag"] in ("warp-only", "reject") for r in routes))
    return cfg


def docker(*args, timeout=30, required=True):
    p = subprocess.run(["docker", *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       timeout=timeout, stdin=subprocess.DEVNULL)
    if required:
        check(p.returncode == 0)
    return p


def inside(*args, required=True):
    return docker("exec", TUNNEL, *args, required=required)


def inspect(name):
    result = docker("inspect", "--type", "container", name, required=False)
    if result.returncode:
        return None
    obj = json.loads(result.stdout)[0]
    check(obj["Name"] == "/" + name and obj["Config"]["Labels"].get(LABEL) == name)
    return obj


def remove(name):
    check(name in (TUNNEL, CLIENT))
    if inspect(name):
        docker("rm", "-f", name)


def guarded():
    rules = inside("nft", "list", "table", "inet", "sm_guard").stdout.decode()
    check('oifname "CloudflareWARP"' in rules and "reject" in rules and "63387" in rules)
    for family in ("-4", "-6"):
        lines = inside("ip", family, "rule", "show").stdout.decode().splitlines()
        for priority, action in (("11700:", "lookup 65743"), ("11710:", "unreachable")):
            check(any(line.startswith(priority) and "63387-63387" in line and action in line
                      for line in lines))


def connected():
    return b"Status update: Connected" in inside(
        "warp-cli", "--accept-tos", "status", required=False).stdout


def trace():
    for address in ("1.1.1.1", "[2606:4700:4700::1111]"):
        response = docker("exec", "--user", f"{UID}:{UID}", TUNNEL, "curl", "-q", "-fsS",
                          "--noproxy", "*", "--connect-timeout", "4", "--max-time", "8",
                          "--resolve", "one.one.one.one:443:" + address,
                          "https://one.one.one.one/cdn-cgi/trace")
        check(re.search(rb"(?m)^warp=(on|plus)\r?$", response.stdout))


def image():
    digest = (ROOT / "image-id").read_text().strip()
    check(re.fullmatch(r"sha256:[a-f0-9]{64}", digest))
    return digest


def start_tunnel():
    check((ROOT / "data/reg.json").is_file())
    for name in ("relay.sock", "stats.sock"):
        s = ROOT / "io" / name
        if s.exists():
            check(s.is_socket())
            s.unlink()
    docker("run", "-d", "--init", "--name", TUNNEL, "--label", LABEL + "=" + TUNNEL,
           "--network=bridge", "--memory=420m", "--memory-swap=420m", "--cpus=0.55",
           "--pids-limit=160", "--cap-add=NET_ADMIN", "--device=/dev/net/tun",
           "--security-opt=no-new-privileges:true", "--log-driver=none",
           "--sysctl=net.ipv6.conf.all.disable_ipv6=0", "--sysctl=net.ipv6.conf.default.disable_ipv6=0",
           "--tmpfs=/tmp:rw,noexec,nosuid,size=40m", "--tmpfs=/run:rw,nosuid,size=16m",
           "-v", str(ROOT / "data") + ":/var/lib/cloudflare-warp",
           "-v", str(ROOT / "app") + ":/opt/edge:ro",
           "-v", str(ROOT / "io") + ":/edge-sock",
           "--entrypoint=/bin/bash", image(), "/opt/edge/entry.sh")
    for _ in range(50):
        if (ROOT / "io/relay.sock").is_socket() and (ROOT / "io/stats.sock").is_socket():
            break
        check(inspect(TUNNEL)["State"]["Running"])
        time.sleep(1)
    else:
        raise RuntimeError("WARP did not initialize")
    guarded()
    check(connected())
    trace()


def client_args():
    return ["run", "--network=container:" + TUNNEL, "--user", f"{UID}:{UID}", "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true", "--read-only", "--pids-limit=75",
            "--memory=170m", "--memory-swap=170m", "--cpus=0.5", "--log-driver=none",
            "--entrypoint=/relay/xray", "-e", "XRAY_LOCATION_ASSET=/relay",
            "-v", str(ROOT / "client") + ":/relay:ro"]


def load_client():
    guarded()
    check(connected())
    data = json.dumps(profile(json.loads(PROFILE.read_bytes()))).encode()
    client = ROOT / "client"
    with tempfile.NamedTemporaryFile(dir=client, suffix=".json", delete=False) as f:
        f.write(data)
        os.fchmod(f.fileno(), 0o400)
        os.fchown(f.fileno(), UID, UID)
    candidate = Path(f.name)
    try:
        docker(*client_args(), "--rm", image(), "run", "-test", "-config", "/relay/" + candidate.name)
        os.replace(candidate, client / "profile.json")
    finally:
        candidate.unlink(missing_ok=True)
    remove(CLIENT)
    docker(*client_args(), "-d", "--init", "--name", CLIENT, "--label", LABEL + "=" + CLIENT,
           image(), "run", "-config", "/relay/profile.json")
    for _ in range(30):
        if b"127.0.0.1:19478" in inside("ss", "-Hltn", "sport", "=", "19478").stdout:
            break
        time.sleep(0.25)
    else:
        raise RuntimeError("Isolated listener unavailable")
    obj = inspect(CLIENT)
    check(obj["State"]["Running"] and obj["HostConfig"]["NetworkMode"] ==
          "container:" + inspect(TUNNEL)["Id"])
    guarded()


def notify(value):
    addr = os.environ.get("NOTIFY_SOCKET")
    if addr:
        if addr.startswith("@"):
            addr = "\0" + addr[1:]
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.sendto(value.encode(), addr)


@contextlib.contextmanager
def locked():
    with (ROOT / "control.lock").open("a") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        yield


def stop():
    for name in (CLIENT, TUNNEL):
        remove(name)


def supervise():
    with locked():
        stop()
        start_tunnel()
        load_client()
    notify("READY=1\nSTATUS=Isolated WARP exit ready")
    missed = 0
    while True:
        time.sleep(8)
        with locked():
            guarded()
            check(inspect(CLIENT)["State"]["Running"])
            if connected():
                missed = 0
            else:
                missed += 1
                if missed == 1:
                    inside("warp-cli", "--accept-tos", "connect", required=False)
                check(missed < 4)
        notify("WATCHDOG=1")


def main():
    os.umask(0o077)
    check(os.geteuid() == 0 and ROOT.resolve() == ROOT and ROOT.stat().st_mode & 0o077 == 0)
    action = sys.argv[1]
    if action == "run":
        supervise()
    elif action == "stop":
        with locked():
            stop()
    elif action == "reload":
        with locked():
            load_client()
    else:
        raise ValueError("Invalid service action")


if __name__ == "__main__":
    main()
