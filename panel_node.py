#!/usr/bin/env python3
"""SERMAKE 4: native 3x-ui worker configuration and pinned panel API."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import socket
import sqlite3
import ssl
import subprocess
import sys
import time
import uuid

PANEL_PORT = 31620
NAMES = {4: "Direct", 2: "Direct IP", 6: "Relay", 8: "Relay WARP"}
ROLES = {"exit": (4, 2), "iran": (6, 8)}
ARCHIVE = "https://github.com/MHSanaei/3x-ui/releases/download/v3.12.0/x-ui-linux-amd64.tar.gz"
DIGEST = "1ec662ba9339c97e827e8f6ddf6f3487421203dc95151bb587f68399416bafd2"
ROOT = Path("/opt/sermake-relay")
PANEL = ROOT / "panel/x-ui"
DATA = Path("/var/lib/sermake-v4-node")
CREDS = Path("/run/credentials/sermake-node.service")


def check(ok, msg="Invalid node configuration"):
    if not ok:
        raise RuntimeError(msg)


def secret():
    return str(uuid.uuid4())


def backend(n):
    return 4 if n == 2 else n


def tag(n):
    return f"sm-{n}"


def template(cfg):
    """Only authenticated, loopback-only gateways are reachable. Unknown tags drop."""
    block = dict(tag="blocked", protocol="blackhole", settings={})
    outbounds = [block]
    rules = [dict(type="field", inboundTag=["api"], outboundTag="api")]
    for b in sorted({backend(n) for n in ROLES[cfg["role"]]}):
        client = dict(id=cfg["internal"][str(b)], encryption="none")
        vnext = dict(address="127.0.0.1", port=31600 + b, users=[client])
        outbounds.append(
            dict(
                tag=f"path-{b}",
                protocol="vless",
                settings=dict(vnext=[vnext]),
                streamSettings=dict(network="tcp", security="none"),
                mux=dict(enabled=False),
            )
        )
        tags = [tag(n) for n in ROLES[cfg["role"]] if backend(n) == b]
        rules.append(dict(type="field", inboundTag=tags, outboundTag=f"path-{b}"))
    rules.append(dict(type="field", network="tcp,udp", outboundTag="blocked"))
    return dict(
        api=dict(services=["HandlerService", "LoggerService", "StatsService", "RoutingService"], tag="api"),
        inbounds=[
            dict(
                listen="127.0.0.1",
                port=cfg.get("api_port", 31621),
                protocol="tunnel",
                settings=dict(rewriteAddress="127.0.0.1"),
                tag="api",
            )
        ],
        log=dict(access="none", error="none", loglevel="none"),
        outbounds=outbounds,
        policy=dict(
            levels={"0": dict(statsUserUplink=True, statsUserDownlink=True, statsUserOnline=True)},
            system=dict(statsInboundUplink=True, statsInboundDownlink=True),
        ),
        routing=dict(domainStrategy="AsIs", rules=rules),
        stats={},
    )


def address(cfg, n):
    return cfg["name"] if n == 4 else cfg["public"]


def sni(cfg, n):
    return cfg["public"] if n == 2 else cfg["name"]


def inbound(cfg, n, ident, certs=CREDS):
    check(n in ROLES[cfg["role"]] and str(uuid.UUID(ident, version=4)) == ident)
    key = "ip" if n == 2 else "domain"
    host = sni(cfg, n)
    files = dict(
        certificateFile=str(certs / (key + ".pem")),
        keyFile=str(certs / (key + ".key")),
        oneTimeLoading=False,
        usage="encipherment",
    )
    tls = dict(
        serverName=host,
        minVersion="1.2",
        certificates=[files],
        alpn=["http/1.1"],
        settings=dict(serverName=host, allowInsecure=False, fingerprint="chrome"),
    )
    stream = dict(
        network="tcp",
        security="tls",
        tlsSettings=tls,
        tcpSettings=dict(acceptProxyProtocol=False, header=dict(type="none")),
    )
    client = dict(
        id=ident,
        email="sm" + str(n) + "-" + secrets.token_hex(5),
        enable=True,
        flow="",
        limitIp=0,
        totalGB=0,
        expiryTime=0,
        subId=secrets.token_hex(8),
        reset=0,
    )
    return dict(
        up=0,
        down=0,
        total=0,
        remark="SERMAKE " + NAMES[n],
        enable=True,
        expiryTime=0,
        trafficReset="never",
        listen=cfg["public"],
        port=31500 + n,
        protocol="vless",
        tag=tag(n),
        settings=json.dumps(dict(clients=[client], decryption="none", fallbacks=[])),
        streamSettings=json.dumps(stream),
        sniffing=json.dumps(dict(enabled=False, destOverride=[])),
        shareAddrStrategy="custom",
        shareAddr=address(cfg, n),
    )


def settings(cfg, folder):
    return {
        "webListen": cfg["listen"],
        "webPort": str(cfg.get("port", PANEL_PORT)),
        "webBasePath": cfg["path"],
        "webCertFile": str(folder / "panel.pem"),
        "webKeyFile": str(folder / "panel.key"),
        "subEnable": "false",
        "subListen": "127.0.0.1",
        "xrayTemplateConfig": json.dumps(template(cfg), separators=(",", ":")),
    }


def initialize(cfg, folder=DATA, binary=PANEL, scope="node-sync"):
    """Seed an isolated, unopened SQLite database only once. Never modify live client rows."""
    os.umask(0o077)
    if (folder / "ready").exists():
        check(
            all((folder / f).is_file() for f in ["x-ui.db", "panel.pem", "panel.key", "token"]),
            "Incomplete worker state",
        )
        return
    db = folder / "x-ui.db"
    check(not db.exists(), "Existing unowned worker database")

    def call(*args):
        p = subprocess.run(
            list(map(str, args)),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=60,
            cwd=folder,
            env=dict(os.environ, XUI_DB_FOLDER=str(folder), XUI_LOG_FOLDER=str(folder), XUI_BIN_FOLDER="bin"),
        )
        check(p.returncode == 0, "Failed initializing private panel")
        return p.stdout

    (folder / "bin").mkdir(mode=0o700, exist_ok=True)
    for f in ("xray-linux-amd64", "geoip.dat", "geosite.dat"):
        src = binary.parent / "bin" / f
        if src.is_file():
            (folder / "bin" / f).symlink_to(src)
    call(
        "openssl",
        "req",
        "-new",
        "-x509",
        "-nodes",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-days",
        "3650",
        "-subj",
        "/CN=SERMAKE private worker",
        "-addext",
        "subjectAltName=IP:" + cfg["listen"],
        "-addext",
        "extendedKeyUsage=serverAuth",
        "-keyout",
        "panel.key",
        "-out",
        "panel.pem",
    )
    output = call(binary, "setting", "-getApiToken", "-tokenName", "sermake", "-tokenScope", scope)
    match = re.search(rb"apiToken:\s*(\S+)", output)
    check(match and len(match[1]) >= 32 and db.is_file(), "No node token")
    (folder / "token").write_bytes(match[1])
    with sqlite3.connect(db) as con:
        for key, value in settings(cfg, folder).items():
            con.execute("DELETE FROM settings WHERE key=?", (key,))
            con.execute("INSERT INTO settings (key,value) VALUES (?,?)", (key, value))
    (folder / "ready").write_text("1")


def descriptor(cfg, folder=DATA):
    cert = ssl.PEM_cert_to_DER_cert((folder / "panel.pem").read_text())
    return dict(
        path=cfg["path"], pin=hashlib.sha256(cert).hexdigest(), token=(folder / "token").read_text().strip()
    )


def registration(info, role, gateway):
    check(
        re.fullmatch(r"/[0-9a-f]{32}/", info["path"])
        and re.fullmatch(r"[a-f0-9]{64}", info["pin"])
        and re.fullmatch("[a-zA-Z0-9_-]{32,100}", info["token"])
    )
    return dict(
        name="SERMAKE-" + role,
        scheme="https",
        address=gateway,
        port=31630 if role == "exit" else 31631,
        basePath=info["path"],
        apiToken=info["token"],
        enable=True,
        allowPrivateAddress=True,
        tlsVerifyMode="pin",
        pinnedCertSha256=info["pin"],
        inboundSyncMode="all",
        inboundTags=[],
    )


def api(cfg, folder=DATA):
    ctx = ssl.create_default_context(cafile=str(folder / "panel.pem"))
    info = descriptor(cfg, folder)

    def call(path, method="GET", body=None, csrf=None):
        c = http.client.HTTPSConnection(cfg["listen"], cfg.get("port", PANEL_PORT), timeout=12, context=ctx)
        try:
            c.connect()
            check(hashlib.sha256(c.sock.getpeercert(binary_form=True)).hexdigest() == info["pin"])
            c.request(
                method,
                cfg["path"].rstrip("/") + path,
                json.dumps(body).encode() if body is not None else None,
                headers={
                    "Authorization": "Bearer " + info["token"],
                    "Content-Type": "application/json",
                    "X-Requested-With": "XMLHttpRequest",
                },
            )
            resp = c.getresponse()
            check(resp.status == 200, "3x-ui HTTP " + str(resp.status) + " on " + path)
            r = json.loads(resp.read(8000000))
            check(r.get("success"), "3x-ui rejected " + path)
            return r.get("obj")
        finally:
            c.close()

    return call


def retry(fn, seconds=55):
    stop = time.monotonic() + seconds
    while True:
        try:
            return fn()
        except (OSError, RuntimeError, ValueError, http.client.HTTPException):
            if time.monotonic() >= stop:
                raise
            time.sleep(1)


PREFIX = "/panel/api/"


def rows(call):
    return call(PREFIX + "inbounds/list") or []


def create_inbounds(cfg, call, certs=CREDS):
    check(not retry(lambda: rows(call)), "Worker already has inbounds")
    for n in ROLES[cfg["role"]]:
        call(PREFIX + "inbounds/add", "POST", inbound(cfg, n, secret(), certs))
    call(PREFIX + "server/restartXrayService", "POST", {})
    result = rows(call)
    check(len(result) == 2, "Two worker inbounds required")
    for n in ROLES[cfg["role"]]:
        (row,) = [x for x in result if x["port"] == 31500 + n]
        check(
            row["enable"]
            and row["tag"] == tag(n)
            and row["listen"] == cfg["public"]
            and row["protocol"] == "vless"
            and row["shareAddr"] == address(cfg, n),
            "Worker inbound mismatch",
        )
    return result


def adopt(call, csrf, info, role, gateway):
    plan = registration(info, role, gateway)
    created = call(PREFIX + "nodes/add", "POST", plan, csrf)
    check(created and created.get("id"), "Master did not acknowledge worker")
    return created["id"]


def assigned(call, role, node_id):
    result = [x for x in rows(call) if x.get("nodeId") == node_id]
    check(len(result) == 2, "Waiting for native 3x-ui inbound synchronization")
    for n in ROLES[role]:
        (row,) = [x for x in result if x["port"] == 31500 + n]
        check(row["remark"] == "SERMAKE " + NAMES[n] and row["protocol"] == "vless" and row["enable"])
    return result


def advertise(call, csrf, cfg, result):
    """3x-ui resets node imports to its management address. Override both endpoint and SNI."""
    for n in ROLES[cfg["role"]]:
        (r,) = [r for r in result if r["port"] == 31500 + n]
        call(
            PREFIX + "hosts/add",
            "POST",
            dict(
                inboundIds=[r["id"]],
                hosts=[address(cfg, n)],
                remark="SERMAKE " + NAMES[n],
                port=31500 + n,
                security="tls",
                sni=sni(cfg, n),
                hostHeader="",
                path="",
                allowInsecure=False,
            ),
            csrf,
        )


def unregister(call, csrf, role, idx, gateway, pin):
    """3x-ui requires removing attached inbounds before deleting the node."""
    nodes = [r for r in call(PREFIX + "nodes/list") or [] if r["id"] == idx]
    if not nodes:
        return
    (r,) = nodes
    check(
        r["name"] == "SERMAKE-" + role
        and r["address"] == gateway
        and r["port"] == (31630 if role == "exit" else 31631)
        and r.get("pinnedCertSha256") == pin,
        "Changed node. No deletion.",
    )
    attached = [row for row in rows(call) if row.get("nodeId") == idx]
    ports = set()
    for row in attached:
        n = row["port"] - 31500
        check(
            n in ROLES[role]
            and n not in ports
            and row["protocol"] == "vless"
            and row["remark"] == "SERMAKE " + NAMES[n],
            "Unknown inbound. No deletion.",
        )
        ports.add(n)
    call(PREFIX + "nodes/setEnable/" + str(idx), "POST", dict(enable=False), csrf)
    for row in attached:
        call(PREFIX + "inbounds/del/" + str(row["id"]), "POST", {}, csrf)
    call(PREFIX + "nodes/del/" + str(idx), "POST", {}, csrf)


if __name__ == "__main__":
    (Path(os.environ["XUI_LOG_FOLDER"]) / "3xipl.log").touch(mode=0o600, exist_ok=True)
    initialize(json.loads((Path(os.environ["CREDENTIALS_DIRECTORY"]) / "settings").read_bytes()))
