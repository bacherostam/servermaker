#!/usr/bin/env python3
"""Isolated permanent SERMAKE profiles for a provisioned split gateway."""
import copy
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time
import urllib.parse
import uuid

MAIN = {4: "Direct", 2: "Direct IP", 8: "Relay WARP", 6: "Relay"}
TEST = {1: "Direct IP", 3: "Direct domain", 5: "Relay", 7: "Relay WARP"}
ROOT = Path("/etc/sermake-profiles")
PROGRAM = Path("/usr/local/sbin/sermake-profiles")
SYSTEM = Path("/etc/systemd/system")
XRAY = "/opt/sermake-relay/xray"
WG = "sm-pair"
TABLE = "sermake_profiles"
MARK = "sermake-profiles-v1"
CERT = "/var/lib/sermake-route-lab/cert-20261226"
UNITS = ("sermake-profile@.service", "sermake-profiles-firewall.service",
         "sermake-profiles-refresh.service", "sermake-profiles-refresh.timer")


def require(ok, label):
    if not ok:
        raise RuntimeError(label)


def run(*a, data=None, soft=False, timeout=30):
    p = subprocess.run([str(x) for x in a], input=data, capture_output=True, timeout=timeout)
    if not soft:
        require(p.returncode == 0, "command failed " + str(a[0]) + " " + str(a[1]))
    return p


def read(*a):
    return run(*a).stdout.decode().strip()


def active(name):
    return run("systemctl", "is-active", "--quiet", name, soft=True).returncode == 0


def unit(n):
    return "sermake-profile@" + str(n) + ".service"


def port(n):
    require(n in MAIN or n == 9, "test ports unavailable")
    return 31500 + n


def ids(role):
    require(role in ("ir", "de"), "unknown role")
    return [8, 6] if role == "ir" else [4, 2, 9]


def new_keys():
    return {str(n): str(uuid.uuid4()) for n in [*MAIN, 9]}


def validate(s):
    role = s["role"]
    expected = {str(n) for n in [*ids(role), 9]}
    keys = s["keys"]
    require(set(keys) == expected and len(set(keys.values())) == len(keys), "invalid key set")
    for v in keys.values():
        u = uuid.UUID(v)
        require(str(u) == v and u.version == 4, "invalid identifier")
    require(ipaddress.IPv4Address(s["public"]).is_global, "expected public IP")
    for a in [s["local"], s["peer"]]:
        addr = ipaddress.IPv4Address(a)
        require(addr.is_private and not addr.is_loopback and not addr.is_unspecified and
                not addr.is_link_local, "invalid tunnel address")
    require(s["peer"] != s["local"], "invalid peer")
    require(re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}",
                         s["name"]), "invalid host")
    require(s["mode"] in ("sni", "dns"), "invalid destination mode")
    require(re.fullmatch("[0-9a-f]{24}", s["run"]), "bad deployment ID")


def profile_uri(s, n):
    validate(s)
    require(n in MAIN and n in ids(s["role"]), "not a public profile")
    name = s["public"] if n == 2 else s["name"]
    dest = s["public"] if s["mode"] == "sni" else name
    fields = dict(encryption="none", security="tls", type="tcp", headerType="none",
                  sni=name, allowInsecure="0")
    label = urllib.parse.quote("SERMAKE " + MAIN[n], safe="")
    return "vless://{}@{}:{}?{}#{}".format(s["keys"][str(n)], dest, port(n),
                                           urllib.parse.urlencode(fields), label)


def network():
    addr, = json.loads(read("ip", "-j", "-4", "addr", "show", "dev", WG))[0]["addr_info"]
    fields = read("wg", "show", WG, "allowed-ips").split()
    require(len(fields) == 2, "expected one peer")
    subnet = ipaddress.IPv4Network(fields[1])
    peer = str(subnet.network_address)
    require(subnet.prefixlen == 32 and
            json.loads(read("ip", "-4", "-j", "route", "get", peer))[0]["dev"] == WG, "peer route")
    return addr["local"], peer


def certificate(directory, target, ip=False):
    key, chain = Path(directory) / "privkey.pem", Path(directory) / "fullchain.pem"
    for f in [key, chain]:
        require(f.is_file() and f.stat().st_uid == 0 and not f.stat().st_mode & 0o022,
                "unsafe certificate file")
    require(not key.stat().st_mode & 0o007, "world readable key")
    run("openssl", "verify", "-purpose", "sslserver", "-verify_ip" if ip else "-verify_hostname",
        target, "-untrusted", chain, chain)
    run("openssl", "x509", "-in", chain, "-checkend", "600", "-noout")
    require(read("openssl", "pkey", "-in", key, "-pubout") ==
            read("openssl", "x509", "-noout", "-pubkey", "-in", chain), "certificate mismatch")
    return {"certificate": chain.read_text().splitlines(), "key": key.read_text().splitlines()}


def ip_pair(addr):
    candidates = []
    for path in {p.resolve() for p in Path("/root/cert").glob("**/fullchain.pem")}:
        try:
            pair = certificate(path.parent, addr, True)
            date = read("openssl", "x509", "-in", path, "-enddate", "-noout").split("=", 1)[1]
            candidates.append((time.strptime(date, "%b %d %H:%M:%S %Y GMT"), pair))
        except (RuntimeError, ValueError, OSError):
            continue
    require(candidates, "no valid IP certificate")
    return max(candidates, key=lambda x: x[0])[1]


def inbound(s, n, pair, *, local_gateway=False):
    tls = n != 9 and not local_gateway
    stream = {"network": "tcp", "security": "tls" if tls else "none"}
    if tls:
        require(pair and pair.get("key") and pair.get("certificate"), "TLS material required")
        stream["tlsSettings"] = {"minVersion": "1.2", "certificates": [pair]}
    bind = "127.0.0.1" if local_gateway and n != 9 else s["public"] if tls else s["local"]
    return {"tag": "profile", "protocol": "vless", "listen": bind,
            "port": port(n), "streamSettings": stream,
            "settings": {"decryption": "none", "clients": [{"id": s["keys"][str(n)]}]},
            "sniffing": {"enabled": True, "destOverride": ["tls", "http", "quic"], "routeOnly": True}}


def build(s, n, template, pair, *, local_gateway=False):
    validate(s)
    require(n in ids(s["role"]), "invalid role")
    out = {t["tag"]: copy.deepcopy(t) for t in template["outbounds"]}
    rules = copy.deepcopy(template["routing"]["rules"])
    require(all(r["inboundTag"] == ["profile"] for r in rules), "unsupported policy")
    require(out["reject"]["protocol"] == "blackhole", "missing deny")
    cfg = {"log": {"loglevel": "none", "access": "none", "error": "none"},
           "dns": copy.deepcopy(template["dns"]), "inbounds": [inbound(s, n, pair, local_gateway=local_gateway)]}
    if s["role"] == "ir":
        require([r["outboundTag"] for r in rules] == ["reject", "direct-ir", "direct-ir", "reject"]
                and "domain:ir" in rules[1]["domain"] and len(rules[2]["ip"]) > 1000
                and len(rules[3]["ip"]) >= 20 and out["direct-ir"]["protocol"] == "freedom"
                and out["direct-ir"]["settings"]["finalRules"][0]["action"] == "block"
                and template["routing"]["domainStrategy"] == "IPIfNonMatch", "missing Iran policy")
        if n == 8:
            route = out["to-de"]
            v, = route["settings"]["vnext"]
            stream = route["streamSettings"]
            require(v["address"] == s["peer"] and v["port"] == 18443 and
                    stream["security"] == "tls" and not stream["tlsSettings"].get("allowInsecure"),
                    "missing secure WARP relay")
        else:
            route = {"tag": "private-exit", "protocol": "vless", "settings": {"vnext": [{
                "address": s["peer"], "port": port(9),
                "users": [{"id": s["keys"]["9"], "encryption": "none"}]}]},
                "streamSettings": {"security": "none", "network": "tcp"}, "mux": {"enabled": False}}
        route["streamSettings"].setdefault("sockopt", {})["interface"] = WG
        # The default outbound is specific to this one listener. No fallback on dial failure.
        cfg["outbounds"] = [route, out["direct-ir"], out["reject"]]
        cfg["routing"] = {"domainStrategy": "IPIfNonMatch", "rules": rules}
    else:
        final = out["warp-only"]["settings"]["finalRules"]
        require(final[0]["action"] == "block" and len(final[0]["ip"]) > 1000 and
                final[-1]["action"] == "allow" and "domain:ir" in rules[0]["domain"] and
                len(rules[1]["ip"]) > 1000 and len(rules[2]["ip"]) >= 20 and
                all(x["outboundTag"] == "reject" for x in rules[:-1]) and
                rules[-1]["outboundTag"] == "warp-only", "missing exit restrictions")
        rules[-1]["outboundTag"] = "external"
        cfg["outbounds"] = [out["reject"], {"tag": "external", "protocol": "freedom",
            "settings": {"targetStrategy": "ForceIP", "finalRules": final}}]
        cfg["routing"] = {"domainStrategy": "AsIs", "rules": rules}
    return cfg


def render(s, n):
    base = Path("/etc/sermake-split" if s["role"] == "ir" else "/etc/sermake-relay")
    template = json.loads((base / "xray.json").read_bytes())
    pair = None if n == 9 else (ip_pair(s["public"]) if n == 2 else certificate(s["cert"], s["name"]))
    return json.dumps(build(s, n, template, pair), sort_keys=True).encode()


def write(path, data, mode=0o600):
    tmp = path.with_name(path.name + "." + secrets.token_hex(8))
    try:
        with tmp.open("xb") as f:
            os.fchmod(f.fileno(), mode)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def guard(s):
    if s["role"] == "ir":
        addr, direction = "sport", " ct state established"
    else:
        addr, direction = "dport", ""
    return ('iifname "%s" ip saddr %s ip daddr %s tcp %s %d%s accept comment "%s"' %
            (WG, s["peer"], s["local"], addr, port(9), direction, MARK))


def extra_table(s):
    lines = ["add table ip " + TABLE]
    if s["role"] == "ir":
        lines += ["add chain ip " + TABLE + " guard { type filter hook output priority -30; policy accept; }",
                  'add rule ip %s guard ip daddr %s tcp dport %d oifname != "%s" drop' %
                  (TABLE, s["peer"], port(9), WG)]
    else:
        lines += ["add chain ip " + TABLE + " guard { type filter hook input priority -30; policy accept; }",
                  'add rule ip %s guard ip daddr %s tcp dport %d iifname != "%s" drop' %
                  (TABLE, s["local"], port(9), WG),
                  'add rule ip %s guard ip daddr %s tcp dport %d ip saddr != %s drop' %
                  (TABLE, s["local"], port(9), s["peer"])]
    return ("\n".join(lines) + "\n").encode()


def ipt(s):
    return ["-d", s["public"], "-p", "tcp", "-m", "multiport", "--dports",
            ",".join(str(port(n)) for n in sorted(ids(s["role"])) if n != 9),
            "-m", "comment", "--comment", MARK, "-j", "ACCEPT"]


def firewall(s, remove=False):
    validate(s)
    key = ["inet", *s["chain"]]
    require(tuple(s["chain"]) in (("sermake_pair", "in_pair"), ("sm_autopair", "input")),
            "unexpected guard")
    exists = not run("nft", "list", "table", "ip", TABLE, soft=True).returncode
    rules = run("nft", "-a", "list", "chain", *key, soft=True).stdout.decode()
    matches = [line for line in rules.splitlines() if 'comment "' + MARK + '"' in line]
    args = ipt(s)
    opened = not run("iptables", "-w", "5", "-C", "INPUT", *args, soft=True).returncode
    if remove:
        if opened:
            run("iptables", "-w", "5", "-D", "INPUT", *args)
        for line in matches:
            h = re.search(r"# handle (\d+)$", line)
            require(h, "rule handle missing")
            run("nft", "delete", "rule", *key, "handle", h[1])
        if exists:
            run("nft", "delete", "table", "ip", TABLE)
        return
    require(network() == (s["local"], s["peer"]) and "18443" in rules and WG in rules,
            "private guard missing")
    if not exists:
        run("nft", "-f", "-", data=extra_table(s))
    if not matches:
        rule = "insert rule " + " ".join(key) + " " + guard(s) + "\n"
        run("nft", "-f", "-", data=rule.encode())
    if not opened and s["role"] == "ir":
        run("iptables", "-w", "5", "-I", "INPUT", "1", *args)


def units():
    return {
        UNITS[0]: """[Unit]
Description=SERMAKE independent profile %i
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=120
StartLimitBurst=5
[Service]
Type=exec
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
LimitCORE=0
MemoryMax=180M
TasksMax=96
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
Environment=XRAY_LOCATION_ASSET=/opt/sermake-relay
StandardInput=file:/etc/sermake-profiles/%i.json
StandardOutput=null
StandardError=null
ExecStart=/opt/sermake-relay/xray run -c stdin:
Restart=on-failure
RestartSec=8
[Install]
WantedBy=multi-user.target
""",
        UNITS[1]: """[Unit]
Description=SERMAKE profile-specific tunnel permissions
Wants=network-online.target
After=network-online.target nftables.service ufw.service docker.service wg-quick@sm-pair.service
Requires=wg-quick@sm-pair.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/sermake-profiles allow
ExecStop=/usr/local/sbin/sermake-profiles close
[Install]
WantedBy=multi-user.target
""",
        UNITS[2]: """[Unit]
Description=Recheck only SERMAKE profile certificates and policies
After=sermake-profiles-firewall.service
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/sermake-profiles refresh
UMask=0077
TimeoutStartSec=120
""",
        UNITS[3]: """[Unit]
Description=Check SERMAKE profile inputs
[Timer]
OnBootSec=6min
OnUnitActiveSec=1h
RandomizedDelaySec=45
[Install]
WantedBy=timers.target
"""}


def dependencies(s):
    return {SYSTEM / (unit(n) + ".d") / "profiles.conf":
            b"[Unit]\nRequires=sermake-profiles-firewall.service\nAfter=sermake-profiles-firewall.service\n"
            for n in ids(s["role"]) if n in (6, 8, 9)}


def listening(n):
    v = read("ss", "-Hltnp", "sport", "=", port(n))
    pid = read("systemctl", "show", unit(n), "--value", "-p", "MainPID")
    return len(v.splitlines()) == 1 and pid != "0" and "pid=" + pid + "," in v and active(unit(n))


def wait_up(n):
    for _ in range(20):
        if listening(n):
            return
        time.sleep(.25)
    raise RuntimeError("profile failed " + str(n))


def refresh(s):
    failed = []
    for n in ids(s["role"]):
        try:
            path = ROOT / (str(n) + ".json")
            old = path.read_bytes()
            updated = render(s, n)
            if updated != old:
                run(XRAY, "run", "-test", "-c", "stdin:", data=updated)
                write(path, updated)
                if active(unit(n)):
                    try:
                        run("systemctl", "restart", unit(n))
                        wait_up(n)
                    except Exception:
                        write(path, old)
                        run("systemctl", "restart", unit(n))
                        raise
        except Exception:
            failed.append(str(n))
    require(not failed, "check certificates or policy for " + ",".join(failed))


def plan(s):
    validate(s)
    require(s["public"] + "/" in read("ip", "-4", "-o", "a"), "wrong server")
    require(network() == (s["local"], s["peer"]), "wrong peer")
    paths = [ROOT, PROGRAM, *(SYSTEM / n for n in UNITS), *dependencies(s)]
    require(not any(p.exists() or p.is_symlink() for p in paths), "already installed")
    require(not any((SYSTEM / (unit(i) + ".d")).exists() or (SYSTEM / unit(i)).exists()
                    for i in ids(s["role"])), "existing unit")
    require(run("nft", "list", "table", "ip", TABLE, soft=True).returncode != 0 and
            MARK not in read("nft", "list", "ruleset"), "guard collision")
    require(tuple(s["chain"]) in (("sermake_pair", "in_pair"), ("sm_autopair", "input")),
            "unknown guard")
    require("18443" in read("nft", "list", "chain", "inet", *s["chain"]), "guard unavailable")
    cfg = {}
    for n in ids(s["role"]):
        require(not read("ss", "-Hltn", "sport", "=", port(n)), "port occupied")
        cfg[n] = render(s, n)
        run(XRAY, "run", "-test", "-c", "stdin:", data=cfg[n])
    return cfg


def owned(s):
    require(ROOT.is_dir() and not ROOT.is_symlink() and (ROOT / "state.json").is_file() and
            json.loads((ROOT / "state.json").read_bytes()) == s, "deployment mismatch")


def rollback(s):
    owned(s)
    require(not (ROOT / "confirmed").exists(), "use explicit removal for confirmed profiles")
    targets = [UNITS[3], *[unit(n) for n in ids(s["role"])], UNITS[1]]
    for name in targets:
        run("systemctl", "disable", "--now", name, soft=True)
        require(not active(name), "unit still running")
    firewall(s, remove=True)
    for path, data in dependencies(s).items():
        if path.is_file() and path.read_bytes() == data:
            path.unlink()
            if not any(path.parent.iterdir()):
                path.parent.rmdir()
    for name, value in units().items():
        path = SYSTEM / name
        if path.is_file() and path.read_text() == value:
            path.unlink()
    if PROGRAM.is_file() and hashlib.sha256(PROGRAM.read_bytes()).hexdigest() == s["digest"]:
        PROGRAM.unlink()
    for n in ids(s["role"]):
        (ROOT / (str(n) + ".json")).unlink(missing_ok=True)
    (ROOT / "state.json").unlink()
    ROOT.rmdir()
    run("systemctl", "daemon-reload")


def install(s, source):
    os.umask(0o077)
    cfg = plan(s)
    require(hashlib.sha256(source).hexdigest() == s["digest"], "program mismatch")
    ROOT.mkdir(mode=0o700)
    write(ROOT / "state.json", json.dumps(s).encode())
    try:
        write(PROGRAM, source, 0o700)
        for n, data in cfg.items():
            write(ROOT / (str(n) + ".json"), data)
        for path, data in dependencies(s).items():
            path.parent.mkdir(mode=0o755)
            write(path, data, 0o644)
        for name, value in units().items():
            write(SYSTEM / name, value.encode(), 0o644)
        run("systemctl", "daemon-reload")
        run("systemd-run", "--quiet", "--collect", "--unit=sermake-profiles-rollback",
            "--on-active=18m", "--timer-property=AccuracySec=1s", PROGRAM, "rollback")
        require(active("sermake-profiles-rollback.timer"), "rollback inactive")
        run("systemctl", "start", UNITS[1])
        for n in cfg:
            run("systemctl", "start", unit(n))
            wait_up(n)
    except BaseException:
        run("systemctl", "stop", "sermake-profiles-rollback.timer", soft=True)
        rollback(s)
        raise


def confirm(s):
    owned(s)
    require(all(listening(n) for n in ids(s["role"])), "listener absent")
    run("systemctl", "enable", UNITS[1], UNITS[3], *[unit(n) for n in ids(s["role"])])
    run("systemctl", "start", UNITS[3])
    require(active(UNITS[3]), "timer unavailable")
    write(ROOT / "confirmed", b"active\n")
    run("systemctl", "stop", "sermake-profiles-rollback.timer", soft=True)


def main():
    os.umask(0o077)
    require(os.geteuid() == 0, "root only")
    action = sys.argv[1] if len(sys.argv) > 1 else "status"
    if action == "tests":
        for n, title in TEST.items():
            print(n, title, "without TLS, lab only")
        return
    s = json.loads((ROOT / "state.json").read_bytes())
    validate(s)
    if action == "status":
        for n in ids(s["role"]):
            print(n, MAIN.get(n, "private handoff"), "active" if listening(n) else "unavailable")
    elif action in ("allow", "close"):
        firewall(s, action == "close")
    elif action == "refresh":
        refresh(s)
    elif action == "rollback":
        if not (ROOT / "confirmed").exists():
            rollback(s)
    elif action == "confirm":
        confirm(s)
    elif action == "remove":
        require(len(sys.argv) == 3 and sys.argv[2] == "--profiles-only", "explicit flag required")
        run("systemctl", "stop", UNITS[3], UNITS[2], "sermake-profiles-rollback.timer", soft=True)
        (ROOT / "confirmed").unlink(missing_ok=True)
        rollback(s)
    else:
        raise RuntimeError("unknown action")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print("SERMAKE profiles:", str(e) if type(e) is RuntimeError else type(e).__name__, file=sys.stderr)
        sys.exit(1)
