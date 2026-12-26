"""Independent TLS 3x-ui Docker instances. No host networking or shared panel database."""
import contextlib
import http.client
import http.cookiejar
import json
from pathlib import Path
import re
import secrets
import socket
import sqlite3
import ssl
import time
import urllib.parse
import urllib.request

import fleet_runtime as rt
import pairing as p
import panel_direct
import panel_node as node
import panel_quality as quality
import relay_policy as policy
import servermaker as sm

PREFIX = "sermake-panel-"
MODES = ("auto", "direct", "warp")


def validate(rows):
    p.check(isinstance(rows, list) and rows, "At least one panel is required.")
    names, ids, ports = set(), set(), set()
    for r in rows:
        key, name = r["id"], r["name"]
        p.check(re.fullmatch(r"[a-z][a-z0-9]{0,19}", key) and key not in ids, "Invalid or duplicate panel ID.")
        p.check(name not in names and r["mode"] in MODES, "Domain already assigned or invalid mode.")
        panel_direct.validate([name])
        names.add(name)
        ids.add(key)
        for port in (r["web"], r["vpn"]):
            p.check(type(port) is int and 1024 <= port <= 65535 and port not in ports,
                    "Use different unprivileged ports for all panels.")
            ports.add(port)


def needs_warp(plan):
    return "warp" in (plan["default"], *plan["exceptions"].values())


def template(plan, denied, ident):
    """Anything outside the provisioned inbound or without a matching rule is blocked."""
    cfg = node.template(dict(role="exit", internal={"4": node.secret(), "9": node.secret()}))
    cfg["outbounds"] = [dict(tag="reject", protocol="blackhole", settings={})]
    routes = {plan["default"], *plan["exceptions"].values()}
    p.check(routes <= {"direct", "warp"} and set(plan["exceptions"]) <= set(quality.SITES))
    if "direct" in routes:
        cfg["outbounds"].append(rt.direct(denied))
    if "warp" in routes:
        p.check(ident, "WARP enrollment missing.")
        cfg["outbounds"].append(rt.via_warp(ident))
    rules = [dict(type="field", inboundTag=["api"], outboundTag="api")]
    def add(tag, **conditions):
        rules.append(dict(type="field", inboundTag=["sm-4"], outboundTag=tag, **conditions))
    add("reject", domain=policy.SUFFIXES + ["ext:sermake-domain.dat:ir"])
    add("reject", ip=denied)
    add("reject", port="25,465,587")
    for site, route in sorted(plan["exceptions"].items()):
        add(route, domain=["domain:"+host for host in quality.SITES[site][2]])
    add(plan["default"], network="tcp,udp")
    rules.append(dict(type="field", network="tcp,udp", outboundTag="reject"))
    cfg["routing"] = dict(domainStrategy="AsIs", rules=rules)
    return cfg


def inbound(r, ident):
    cfg = dict(role="exit", name=r["name"], public="0.0.0.0")
    data = node.inbound(cfg, 4, ident, Path("/tls"))
    data.update(port=r["vpn"], remark="SERMAKE " + r["id"],
                sniffing=json.dumps(dict(enabled=True, destOverride=["http", "tls", "quic"], routeOnly=True)))
    return data


def folder(r):
    p.check(re.fullmatch(r"[a-z][a-z0-9]{0,19}", r["id"]))
    dest = rt.ROOT / r["id"]
    p.check(not dest.is_symlink() and dest.name not in ("bin", "warp", "assets", "code"))
    return dest


def container(r):
    return PREFIX + r["id"]


def owned(name, owner, kind="container"):
    result = rt.docker(kind, "inspect", name, optional=True)
    if result.returncode:
        p.check(b"No such" in result.stderr or b"not found" in result.stderr, "Docker inspection failed.")
        return None
    obj, = json.loads(result.stdout)
    labels = obj["Config"]["Labels"] if kind == "container" else obj["Labels"]
    p.check(obj["Name"].lstrip("/") == name and labels and labels.get(rt.LABEL) == owner,
            "Unmanaged Docker name conflict. No takeover.")
    return obj


def credentials(r):
    return json.loads((folder(r) / "access").read_bytes())


def seed(r, denied, ident):
    directory = folder(r)
    db = directory / "db"
    db.mkdir(mode=0o700)
    account = dict(panel_path="/"+secrets.token_hex(16)+"/", panel_user="sm"+secrets.token_hex(6),
                   panel_password=secrets.token_urlsafe(27))
    p.put(directory/"access", json.dumps(account))
    # Do not place login data in the host process arguments or Docker metadata.
    script = ('set -eu; read -r user; read -r pass; read -r path; '
              'exec /app/x-ui setting -username "$user" -password "$pass" -webBasePath "$path" '
              '-listenIP 0.0.0.0 -port "$1"')
    data = "\n".join(account[k] for k in ("panel_user", "panel_password", "panel_path")) + "\n"
    rt.docker("run", "--rm", "-i", "--network=none", *rt.LIMIT, "-v", str(db)+":/etc/x-ui",
              "--entrypoint=/bin/sh", rt.IMAGE, "-c", script, "init", str(r["web"]), data=data.encode(), timeout=70)
    path = db / "x-ui.db"
    p.check(path.is_file() and not path.is_symlink(), "3x-ui initialization failed.")
    settings = dict(webCertFile="/tls/domain.pem", webKeyFile="/tls/domain.key",
                    subEnable="false", subListen="127.0.0.1",
                    xrayTemplateConfig=json.dumps(template(r["plan"], denied, ident), separators=(",", ":")))
    with sqlite3.connect(path) as con:
        for key, value in settings.items():
            con.execute("DELETE FROM settings WHERE key=?", (key,))
            con.execute("INSERT INTO settings (key,value) VALUES (?,?)", (key, value))


def start(r, bind):
    name, directory = container(r), folder(r)
    p.check(owned(name, r["owner"]) is None)
    if not owned(name, r["owner"], "network"):
        rt.docker("network", "create", "--label", rt.LABEL+"="+r["owner"], name)
    ports = [arg for port in (r["web"], r["vpn"]) for arg in ("-p", f"{bind}:{port}:{port}/tcp")]
    rt.docker("run", "-d", "--init", "--name", name, "--network", name,
              "--label", rt.LABEL+"="+r["owner"], "--restart=unless-stopped", *rt.LIMIT,
              *ports, "-v", str(directory/"db")+":/etc/x-ui",
              "-v", str(directory/"tls")+":/tls:ro",
              "-v", str(rt.route.BIN/"sermake-domain.dat")+":/app/bin/sermake-domain.dat:ro",
              "-e", "XRAY_LOCATION_ASSET=/app/bin", "-e", "TZ=UTC",
              "--entrypoint=/app/x-ui", rt.IMAGE)
    if needs_warp(r["plan"]):
        adapter(r)


def adapter(r):
    name = container(r)
    main = owned(name, r["owner"])
    p.check(main and main["State"]["Running"])
    side = name + "-socket"
    old = owned(side, r["owner"])
    if old:
        if old["State"]["Running"] and old["HostConfig"]["NetworkMode"] == "container:"+main["Id"]:
            return
        rt.docker("rm", "-f", side)
    rt.docker("run", "-d", "--init", "--name", side, "--network=container:"+main["Id"],
              "--label", rt.LABEL+"="+r["owner"], "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
              "--read-only", "--memory=48m", "--pids-limit=120", "--log-driver=none",
              "-v", str(rt.w.ROOT/"io")+":/edge:ro", "--entrypoint=/usr/bin/socat", rt.w.image(),
              f"TCP4-LISTEN:{rt.WPORT},bind=127.0.0.1,reuseaddr,fork", "UNIX-CONNECT:/edge/relay.sock")
    time.sleep(0.35)
    p.check(owned(side, r["owner"])["State"]["Running"], "WARP connector failed.")


def stop(r, *, network=False):
    for name in (container(r)+"-socket", container(r)):
        if owned(name, r["owner"]):
            rt.docker("rm", "-f", "-v", name)
    if network and owned(container(r), r["owner"], "network"):
        rt.docker("network", "rm", container(r))


def verify_tls(r, bind, port):
    with socket.create_connection((bind, port), timeout=5) as raw:
        with ssl.create_default_context().wrap_socket(raw, server_hostname=r["name"]) as tls:
            pem = (folder(r)/"tls/domain.pem").read_text().split("-----END CERTIFICATE-----")[0]
            leaf = ssl.PEM_cert_to_DER_cert(pem+"-----END CERTIFICATE-----\n")
            p.check(leaf == tls.getpeercert(binary_form=True), "Different TLS certificate served.")


@contextlib.contextmanager
def session(r, bind):
    account = credentials(r)
    sm.REDACTIONS.update(account.values())

    class Connect(urllib.request.HTTPSHandler):
        def https_open(self, request):
            class Local(http.client.HTTPSConnection):
                def connect(self):
                    raw = socket.create_connection((bind, r["web"]), self.timeout)
                    self.sock = self._context.wrap_socket(raw, server_hostname=r["name"])
            return self.do_open(Local, request, context=ssl.create_default_context())

    base = f"https://{r['name']}:{r['web']}" + account["panel_path"].rstrip("/")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), sm.NoRedirect(),
                                        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), Connect())
    def api(path, method="GET", body=None, csrf=None):
        headers = {"X-Requested-With": "XMLHttpRequest"}
        if csrf:
            headers["X-CSRF-Token"] = csrf
        response = sm.request(base+path, method, body, opener=opener, headers=headers, timeout=12)
        p.check(response.get("success"), "3x-ui API operation failed.")
        return response.get("obj")

    csrf = api("/csrf-token")
    api("/login", "POST", dict(username=account["panel_user"], password=account["panel_password"]), csrf)
    csrf = api("/csrf-token")
    try:
        yield api, csrf
    finally:
        with contextlib.suppress(Exception):
            api("/logout", "POST", {}, csrf)


def provision(r, bind):
    node.retry(lambda: verify_tls(r, bind, r["web"]), 40)
    with session(r, bind) as (api, csrf):
        p.check(not node.rows(api), "Fresh panel already contains inbounds.")
        ident = node.secret()
        api(node.PREFIX+"inbounds/add", "POST", inbound(r, ident), csrf)
        api(node.PREFIX+"server/restartXrayService", "POST", {}, csrf)
        rows = node.rows(api)
        p.check(len(rows) == 1 and rows[0]["port"] == r["vpn"] and rows[0]["shareAddr"] == r["name"])
        links = api(node.PREFIX+"inbounds/allLinks") or []
        p.check(len(links) == 1, "Missing panel-generated client link.")
        u = urllib.parse.urlsplit(links[0])
        opts = dict(urllib.parse.parse_qsl(u.query))
        p.check(u.scheme == "vless" and u.hostname == r["name"] and u.port == r["vpn"]
                and u.username == ident and opts.get("security") == "tls"
                and opts.get("sni", u.hostname) == r["name"] and opts.get("type") in ("tcp", "raw")
                and opts.get("allowInsecure", "0") in ("0", "false"), "Unsafe client export.")
    node.retry(lambda: verify_tls(r, bind, r["vpn"]), 45)
    return ident


def client(r, bind, ident):
    return dict(protocol="vless", settings=dict(vnext=[dict(address=bind, port=r["vpn"],
                users=[dict(id=ident, encryption="none")])]), mux=dict(enabled=False),
                streamSettings=dict(network="tcp", security="tls",
                                    tlsSettings=dict(serverName=r["name"], allowInsecure=False)))


def verify_user(r, bind, ident):
    with rt.local_client(client(r, bind, ident)) as port:
        p.check(quality.verify_exit(port, r["plan"]["default"] == "warp"), "Client exit verification failed.")
        rt.route.udp_probe(port)
