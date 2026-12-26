#!/usr/bin/env python3
"""Opt-in, short-lived SERMAKE route comparison. No changes to running Xray profiles."""
import base64
import copy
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
import uuid

# id -> endpoint, TLS, WARP. All sessions use TCP to keep the transport fixed.
MATRIX = {
    1: ("ip", False, False), 2: ("ip", True, False),
    3: ("domain", False, False), 4: ("domain", True, False),
    5: ("domain", False, False), 6: ("domain", True, False),
    7: ("domain", False, True), 8: ("domain", True, True),
}
HOSTS = ["full:" + x for x in ("www.instagram.com", "instagram.com",
          "www.python.org", "www.cloudflare.com", "stun.cloudflare.com")]
XRAY = "/opt/sermake-relay/xray"
ROOT = Path("/run/sermake-route-lab")
UNIT = "sermake-route-lab"
TABLE = "sermake_route_lab"
WGPORT = 32759
LIFETIME = 1200


def require(condition, label):
    if not condition:
        raise RuntimeError(label)


def port(n):
    return 32750 + n


def sets(role, ids):
    return sorted(i for i in ids if (role == "ir") == (i >= 5))


def make_plan(ids):
    require(ids and set(ids) <= MATRIX.keys(), "bad route ID")
    return {"ids": sorted(set(ids)), "run": secrets.token_hex(8),
            "keys": {str(i): str(uuid.uuid4()) for i in set(ids) | {9}}}


def check_plan(plan):
    require(re.fullmatch("[a-f0-9]{16}", plan["run"]), "run format")
    require(plan["ids"] and set(plan["ids"]) <= MATRIX.keys(), "bad route")
    require(all(str(uuid.UUID(plan["keys"][str(n)], version=4)) == plan["keys"][str(n)]
                for n in plan["ids"] + [9]), "bad user")
    require(len(set(plan["keys"].values())) == len(plan["keys"]), "duplicate user")


def outbound(n, plan, ip, name):
    """V2Fly on Windows validates either the actual IP SAN or the real DNS name."""
    kind, tls, _ = MATRIX[n]
    dest = ip if kind == "ip" else name
    stream = {"network": "tcp", "security": "tls" if tls else "none"}
    if tls:
        stream["tlsSettings"] = {"serverName": dest, "allowInsecure": False}
    return {"protocol": "vless", "settings": {"vnext": [{
        "address": dest, "port": port(n),
        "users": [{"id": plan["keys"][str(n)], "encryption": "none"}]}]},
        "streamSettings": stream, "mux": {"enabled": False}}


def inbound(n, bind, plan, tls_pair=None):
    stream = {"network": "tcp", "security": "none"}
    if n != 9 and MATRIX[n][1]:
        require(tls_pair, "certificate missing")
        stream.update(security="tls", tlsSettings={"certificates": [tls_pair]})
    return {"tag": "r" + str(n), "protocol": "vless", "listen": bind,
            "port": port(n), "streamSettings": stream,
            "settings": {"decryption": "none", "clients": [
                {"id": plan["keys"][str(n)]}]}}


def rule(tags, route, **fields):
    return {"type": "field", "inboundTag": tags, "outboundTag": route, **fields}


def config(role, base, plan, pub, wg, peer, certs):
    check_plan(plan)
    ids = sets(role, plan["ids"])
    ins = [inbound(n, pub, plan, certs.get(n)) for n in ids]
    via = bool(set(plan["ids"]) & {5, 6})
    if role == "de" and via:
        ins.append(inbound(9, wg, plan))
    require(ins, "no local listener")
    tags = [i["tag"] for i in ins]
    out = [{"tag": "reject", "protocol": "blackhole"}]
    rules = []
    prod = {t["tag"]: t for t in base["outbounds"]}
    if role == "ir":
        for tag in ("direct-ir", "to-de"):
            require(tag in prod, "missing relay")
        require(prod["to-de"]["settings"]["vnext"][0]["address"] == peer, "wrong relay")
        require(prod["to-de"]["streamSettings"]["security"] == "tls" and
                not prod["to-de"]["streamSettings"]["tlsSettings"].get("allowInsecure"),
                "bad relay TLS")
        # Preserve the domestic classification and private-address deny rules.
        for r in base["routing"]["rules"]:
            require(r["outboundTag"] in ("direct-ir", "reject"), "unexpected entry policy")
            rules.append({**copy.deepcopy(r), "inboundTag": tags})
        out.append(copy.deepcopy(prod["direct-ir"]))
        if via:
            link = {"protocol": "vless", "tag": "private-exit",
                    "settings": {"vnext": [{"address": peer, "port": WGPORT,
                    "users": [{"id": plan["keys"]["9"], "encryption": "none"}]}]},
                    "streamSettings": {"network": "tcp", "security": "none"},
                    "mux": {"enabled": False}}
            out.append(link)
        if set(ids) & {7, 8}:
            out.append(copy.deepcopy(prod["to-de"]))
        for i in ids:
            rules.append(rule(["r" + str(i)], "to-de" if MATRIX[i][2] else "private-exit",
                              domain=HOSTS, port="443,3478"))
    else:
        # A separate unprivileged process can only reach the benchmark destinations.
        # Keep the German address guard, without using the production socket mark.
        guard = prod["warp-only"]["settings"]["finalRules"]
        require(guard[0]["action"] == "block" and len(guard[0]["ip"]) > 1000, "missing guard")
        out.append({"tag": "test-exit", "protocol": "freedom",
                    "settings": {"targetStrategy": "ForceIP", "finalRules": copy.deepcopy(guard)}})
        for r in base["routing"]["rules"]:
            if r["outboundTag"] == "reject":
                rules.append({**copy.deepcopy(r), "inboundTag": tags})
        rules.append(rule(tags, "test-exit", domain=HOSTS, port="443,3478"))
    return {"log": {"loglevel": "none", "access": "none", "error": "none"},
            "dns": copy.deepcopy(base["dns"]), "inbounds": ins, "outbounds": out,
            "routing": {"domainStrategy": "IPOnDemand", "rules": rules}}


def run(*a, data=None, must=True):
    p = subprocess.run(list(map(str, a)), input=data, capture_output=True, timeout=16)
    if must:
        require(p.returncode == 0, "command failed: " + str(a[0]))
    return p


def read(*a):
    return run(*a).stdout.decode().strip()


def cert(directory, target, ip=False):
    key, chain = Path(directory) / "privkey.pem", Path(directory) / "fullchain.pem"
    require(key.is_file() and chain.is_file() and key.stat().st_mode & 0o007 == 0,
            "private key missing or world accessible")
    run("openssl", "verify", "-purpose", "sslserver", "-verify_ip" if ip else "-verify_hostname",
        target, "-untrusted", chain, chain)
    run("openssl", "x509", "-in", chain, "-checkend", LIFETIME + 30, "-noout")
    require(read("openssl", "pkey", "-in", key, "-pubout") ==
            read("openssl", "x509", "-in", chain, "-noout", "-pubkey"), "key mismatch")
    return {"certificate": chain.read_text().splitlines(), "key": key.read_text().splitlines()}


def ip_cert(addr):
    for p in Path("/root/cert").glob("**/fullchain.pem"):
        try:
            return cert(p.parent, addr, True)
        except RuntimeError:
            continue
    raise RuntimeError("no valid public IP certificate")


def auth_network(role, pub, peer_public):
    for ip in (pub, peer_public):
        require(isinstance(ipaddress.ip_address(ip), ipaddress.IPv4Address)
                and ipaddress.ip_address(ip).is_global, "expected public IP")
    client = os.environ["SSH_CONNECTION"].split()[0]
    require(ipaddress.IPv4Address(client).is_global and client not in (pub, peer_public), "client")
    require(pub + "/" in read("ip", "-4", "-o", "a"), "wrong server")
    wg, = json.loads(read("ip", "-4", "-j", "addr", "show", "dev", "sm-pair"))[0]["addr_info"]
    fields = read("wg", "show", "sm-pair", "allowed-ips").split()
    require(len(fields) == 2, "one private peer expected")
    net = ipaddress.IPv4Network(fields[1])
    local, peer = wg["local"], str(net.network_address)
    require(net.prefixlen == 32 and net.is_private and not net.is_loopback and
            ipaddress.IPv4Address(local).is_private and
            json.loads(read("ip", "-j", "route", "get", peer))[0]["dev"] == "sm-pair",
            "wrong tunnel")
    require(role in ("ir", "de"), "invalid role")
    return client, local, peer


def prepare(opts):
    role, plan = opts["role"], opts["plan"]
    pub, name = opts["ip"], opts["name"]
    check_plan(plan)
    client, wg, peer = auth_network(role, pub, opts["other"])
    base_dir = Path("/etc/sermake-split" if role == "ir" else "/etc/sermake-relay")
    template = json.loads((base_dir / "xray.json").read_bytes())
    ids = sets(role, plan["ids"])
    certs = {}
    if 2 in ids:
        certs[2] = ip_cert(pub)
    for n in set(ids) & {4, 6, 8}:
        certs[n] = cert(opts["cert_dir"], name)
    cfg = config(role, template, plan, pub, wg, peer, certs)
    data = json.dumps(cfg).encode()
    run(XRAY, "run", "-test", "-c", "stdin:", data=data)
    lo = [r["port"] for r in cfg["inbounds"]]
    require(all(not read("ss", "-Hltn", "sport", "=", str(p)) for p in lo), "port busy")
    meta = dict(client=client, pub=pub, tag=plan["run"], ports=[port(i) for i in ids],
                wg=wg, peer=peer, private=WGPORT in lo,
                reply=bool(set(ids) & {5, 6}))
    return data, meta


def nft_inbound(meta):
    v = ["add table ip " + TABLE,
         "add chain ip " + TABLE + " guard { type filter hook input priority -20; policy accept; }"]
    if meta["ports"]:
        ports = ", ".join(map(str, meta["ports"]))
        v.append("add rule ip %s guard ip daddr %s tcp dport { %s } ip saddr != %s drop" %
                 (TABLE, meta["pub"], ports, meta["client"]))
    if meta["private"]:
        v.append('add rule ip %s guard ip daddr %s tcp dport %s iifname != "sm-pair" drop' %
                 (TABLE, meta["wg"], WGPORT))
        v.append("add rule ip %s guard ip daddr %s tcp dport %s ip saddr != %s drop" %
                 (TABLE, meta["wg"], WGPORT, meta["peer"]))
    return ("\n".join(v) + "\n").encode()


def ipt(m):
    return ["-s", m["client"], "-d", m["pub"], "-p", "tcp", "-m", "multiport",
            "--dports", ",".join(map(str, m["ports"])), "-m", "comment", "--comment",
            UNIT + "-" + m["tag"], "-j", "ACCEPT"]


def guard_chain():
    for table, chain in [("sm_autopair", "input"), ("sermake_pair", "in_pair")]:
        key = ["inet", table, chain]
        result = run("nft", "list", "chain", *key, must=False)
        if result.returncode == 0 and b'sm-pair' in result.stdout and b'18443' in result.stdout:
            return key
    raise RuntimeError("no managed WireGuard guard")


def active(tag):
    return run("systemctl", "is-active", "--quiet", tag, must=False).returncode == 0


def clean(tag, timed=False):
    if not ROOT.is_dir():
        return
    m = json.loads((ROOT / "meta").read_bytes())
    require(tag == m["tag"], "different test is active")
    run("systemctl", "stop", UNIT + ".service", must=False)
    require(not active(UNIT + ".service"), "listener not stopped")
    if m["ports"]:
        args = ipt(m)
        if run("iptables", "-w", "5", "-C", "INPUT", *args, must=False).returncode == 0:
            run("iptables", "-w", "5", "-D", "INPUT", *args)
    if m["private"] or m.get("reply"):
        key = guard_chain()
        for row in read("nft", "-a", "list", "chain", *key).splitlines():
            if ('comment "' + UNIT + "-" + tag + '"') in row:
                handle = re.search(r"# handle (\d+)$", row)
                require(handle, "unexpected rule")
                run("nft", "delete", "rule", *key, "handle", handle[1])
    if run("nft", "list", "table", "ip", TABLE, must=False).returncode == 0:
        run("nft", "delete", "table", "ip", TABLE)
    if not timed:
        run("systemctl", "stop", UNIT + "-cleanup.timer", must=False)
    for name in ("config", "stop.py", "meta"):
        (ROOT / name).unlink(missing_ok=True)
    ROOT.rmdir()


def start(opts, source):
    os.umask(0o077)
    data, m = prepare(opts)
    require(not active(UNIT + ".service") and not active(UNIT + "-cleanup.timer"), "busy")
    require(run("nft", "list", "table", "ip", TABLE, must=False).returncode != 0, "table busy")
    if m["private"] or m.get("reply"):
        key = guard_chain()
    ROOT.mkdir(mode=0o700)
    (ROOT / "meta").write_text(json.dumps(m))
    try:
        (ROOT / "stop.py").write_text(source + "\nclean(" + repr(m["tag"]) + ", True)\n")
        run("systemd-run", "--quiet", "--collect", "--unit=" + UNIT + "-cleanup",
            "--on-active=" + str(LIFETIME + 10) + "s", "--timer-property=AccuracySec=1s",
            "/usr/bin/python3", "-B", ROOT / "stop.py")
        require(active(UNIT + "-cleanup.timer"), "no cleanup timer")
        run("nft", "-f", "-", data=nft_inbound(m))
        if m["ports"]:
            run("iptables", "-w", "5", "-I", "INPUT", "1", *ipt(m))
        if m["private"]:
            run("nft", "insert", "rule", *key, "iifname", '"sm-pair"', "ip", "saddr",
                m["peer"], "ip", "daddr", m["wg"], "tcp", "dport", WGPORT,
                "accept", "comment", '"' + UNIT + "-" + m["tag"] + '"')
        if m["reply"]:
            run("nft", "insert", "rule", *key, "iifname", '"sm-pair"', "ip", "saddr",
                m["peer"], "ip", "daddr", m["wg"], "tcp", "sport", WGPORT,
                "ct", "state", "established", "accept", "comment", '"' + UNIT + "-" + m["tag"] + '"')
        (ROOT / "config").write_bytes(data)
        props = ["RuntimeMaxSec=" + str(LIFETIME), "DynamicUser=yes", "PrivateTmp=yes",
                 "NoNewPrivileges=yes", "ProtectSystem=strict", "MemoryMax=160M", "CPUQuota=65%",
                 "StandardInput=file:" + str(ROOT / "config"), "StandardOutput=null",
                 "StandardError=null", "LimitCORE=0", "Restart=no"]
        run("systemd-run", "--unit=" + UNIT, "--collect", "--quiet",
            *["--property=" + p for p in props], XRAY, "run", "-c", "stdin:")
        for _ in range(25):
            time.sleep(.2)
            if active(UNIT) and all("xray" in read("ss", "-Hltnp", "sport", "=", str(p))
                                   for p in m["ports"] + ([WGPORT] if m["private"] else [])):
                (ROOT / "config").unlink()
                return
        raise RuntimeError("isolated service did not start")
    except BaseException:
        clean(m["tag"])
        raise


def execute(action, args, source):
    require(os.geteuid() == 0, "root required")
    if action == "check":
        prepare(args)
    elif action == "start":
        start(args, source)
    elif action == "stop":
        clean(args["plan"]["run"])
    else:
        raise RuntimeError("unsupported operation")
    print("LAB-OK")
