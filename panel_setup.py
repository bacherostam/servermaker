#!/usr/bin/env python3
"""Fresh two-host installs only. One native panel, two private workers and four TLS inbounds."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import sys
import tarfile
import tempfile
import time
import urllib.parse
import uuid

import pairing as p
import panel_node as node
import panel_certs as cert
import panel_direct as direct
import panel_quality as quality
import sermake_profiles as pf

ROOT = cert.ROOT
BIN = node.ROOT
WORKER = "sermake-node.service"
LIMIT = Path("/etc/fail2ban/jail.d/sermake-v4.local")
FILTER = Path("/etc/fail2ban/filter.d/sermake-v4.conf")
LOG = Path("/var/log/sermake-v4/3xipl.log")


def install_worker():
    """Download only the tagged Linux amd64 release. Never extract archive paths."""
    parent = node.PANEL.parent
    parent.mkdir(mode=0o755)
    (parent / "bin").mkdir(mode=0o755)
    parent.chmod(0o755)
    (parent / "bin").chmod(0o755)
    with tempfile.TemporaryDirectory(dir=p.HOME) as tmp:
        package = Path(tmp) / "worker.tgz"
        for attempt in range(3):
            result = p.cmd(
                "curl",
                "-q",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "-fsSL",
                "--max-time",
                420,
                "--max-filesize",
                90000000,
                "--continue-at",
                "-",
                "-o",
                package,
                node.ARCHIVE,
                timeout=440,
                optional=True,
            )
            if result.returncode == 0:
                break
        digest = hashlib.sha256()
        with package.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
        p.check(digest.hexdigest() == node.DIGEST, "Unverified 3x-ui 3.12.0 worker archive")
        with tarfile.open(package) as arc:
            for name in ("x-ui", "bin/xray-linux-amd64", "bin/geoip.dat", "bin/geosite.dat"):
                (member,) = [m for m in arc if m.name.removeprefix("./") == "x-ui/" + name]
                p.check(member.isfile() and 0 < member.size < 100000000)
                raw = arc.extractfile(member).read()
                p.put(parent / name, raw, 0o644 if name.endswith(".dat") else 0o755)
    p.put(parent / "initialize.py", (p.HOME / "panel_node.py").read_bytes(), 0o755)


def preview(s, sm):
    p.vacant([node.DATA, Path("/var/lib/private/sermake-v4-node"), LIMIT, FILTER, LOG.parent])
    if s["role"] == "exit":
        p.check(sm.CONFIRMED.exists(), "Confirm SSH and firewall setup before opening native profiles.")
        return cert.direct_input(sm, s["ip"])


def prepare(s, sm, params):
    ROOT.mkdir(mode=0o700)
    ssh_guard(sm)
    install_worker()
    if s["role"] == "exit":
        p.put(p.HOME / "servermaker.py", Path(sm.__file__).read_bytes())
        s["direct_candidates"] = params
        (ROOT / "letsencrypt").mkdir(mode=0o700)
        p.cmd("docker", "pull", cert.IMAGE, timeout=600)
        cert.deploy(dict(role="exit", public=s["ip"], email=sm.read_state()["email"]), "ip", True)


def select_direct(s, sock, sm):
    if s["role"] == "iran":
        direct.compare(s, sock, None)
        return
    candidates = s["direct_candidates"]
    ordered = direct.compare(s, sock, list(candidates))
    for name in ordered:
        plan = candidates[name]
        token = None
        if plan.get("provider"):
            try:
                cert.provider_addresses(name, s["ip"])
            except (OSError, p.PairError):
                continue
        else:
            token, zid = sm.dns_token_for(plan["zone"], allow_prompt=False, expected_zone_id=plan["zone_id"])
            if not token or zid != plan["zone_id"]:
                continue
            rows = cert.records(sm, token, zid, name)
            if rows and not cert.exact(rows, name, s["ip"]):
                continue
        s["direct"] = dict(plan)
        s["direct"].pop("existing", None)
        del s["direct_candidates"]
        p.save(s)
        print("  Selected Direct:", name, "on TCP 31504", flush=True)
        cfg = dict(plan, role="exit", public=s["ip"], email=sm.read_state()["email"])
        cert.deploy(cfg, "domain", True)
        cert.publish(sm, s, token)
        return
    raise p.PairError("Direct DNS or credentials changed during measurement.")


def app_config(s, row, name, shared):
    inside, other = p.addresses(s)
    iran = s["role"] == "iran"
    cfg = dict(
        role=s["role"],
        name=name,
        public=s["ip"],
        listen=inside if iran else "127.0.0.1",
        path="/" + secrets.token_hex(16) + "/",
        internal={str(key): node.secret() for key in (4, 6, 8)},
    )
    if not iran:
        cfg.update(zone=s["direct"]["zone"], zone_id=s["direct"]["zone_id"], email=row["email"])
        if s["direct"].get("provider"):
            cfg["provider"] = True
    keys = pf.new_keys()
    keys["9"] = shared
    side = "ir" if iran else "de"
    routing = dict(
        role=side,
        public=s["ip"],
        name=name,
        local=inside,
        peer=other,
        mode="sni" if iran else "dns",
        keys={str(i): keys[str(i)] for i in set(pf.ids(side) + [9])},
        run=secrets.token_hex(12),
    )
    pf.validate(routing)
    cfg["routing"] = routing
    return cfg


def gateways(cfg, template=None):
    """The worker performs native VLESS authentication, accounting and IP attribution."""
    iran = cfg["role"] == "iran"
    base = Path("/etc/sermake-split" if iran else "/etc/sermake-relay")
    if template is None:
        template = json.loads((base / "xray.json").read_bytes())
    for n in (6, 8) if iran else (4, 9):
        c = pf.build(cfg["routing"], n, template, None, local_gateway=True)
        if n != 9:
            (b,) = c["inbounds"]
            b.update(listen="127.0.0.1", port=31600 + n, streamSettings=dict(network="tcp", security="none"))
            b["settings"]["clients"] = [{"id": cfg["internal"][str(n)]}]
        yield n, json.dumps(c, sort_keys=True).encode()


def policy(cfg, first=False):
    for n, raw in gateways(cfg):
        dest = ROOT / (str(n) + ".json")
        if dest.exists() and dest.read_bytes() == raw:
            continue
        p.cmd(
            pf.XRAY,
            "run",
            "-test",
            "-c",
            "stdin:",
            data=raw,
            env=dict(os.environ, XRAY_LOCATION_ASSET=str(BIN)),
        )
        previous = None if first else dest.read_bytes()
        p.put(dest, raw)
        if previous:
            try:
                p.cmd("systemctl", "restart", f"sermake-path-{n}.service")
            except Exception:
                p.put(dest, previous)
                p.cmd("systemctl", "restart", f"sermake-path-{n}.service")
                raise


def worker_unit(role):
    files = ["settings", "domain.pem", "domain.key"]
    if role == "exit":
        files += ["ip.pem", "ip.key"]
    hidden = "\n".join(f"LoadCredential={k}:{ROOT}/{k}" for k in files)
    return f"""[Unit]
Description=SERMAKE 3x-ui private {role} worker
After=network-online.target wg-quick@sm-pair.service
Wants=network-online.target wg-quick@sm-pair.service
[Service]
DynamicUser=yes
StateDirectory=sermake-v4-node
StateDirectoryMode=0700
LogsDirectory=sermake-v4
LogsDirectoryMode=0700
WorkingDirectory={node.DATA}
Environment=XUI_DB_FOLDER={node.DATA}
Environment=XUI_LOG_FOLDER={LOG.parent}
Environment=XUI_BIN_FOLDER=bin
Environment=XUI_ENABLE_FAIL2BAN=true
{hidden}
ExecStartPre=/usr/bin/python3 -IB {node.PANEL.parent}/initialize.py
ExecStart={node.PANEL}
NoNewPrivileges=yes
ProtectHome=yes
ProtectSystem=strict
PrivateTmp=yes
PrivateDevices=yes
UMask=0077
LimitCORE=0
StandardOutput=null
StandardError=null
Restart=on-failure
RestartSec=8
[Install]
WantedBy=multi-user.target
"""


def bridge(s, sm):
    net = json.loads(p.out("docker", "network", "inspect", "servermaker_default"))[0]
    dev = sm.docker_bridge()
    gw = str(ipaddress.IPv4Address(net["IPAM"]["Config"][0]["Gateway"]))
    p.check(ipaddress.ip_address(gw).is_private and dev == "br-servermaker")
    s["bridge"] = gw
    p.save(s)
    for name, listen, target in (("exit", 31630, "127.0.0.1"), ("iran", 31631, p.addresses(s)[1])):
        key = "sermake-admin-" + name
        p.unit(
            s,
            key + ".socket",
            f"""[Unit]
Description=Private 3x-ui API bridge {name}
After=docker.service wg-quick@sm-pair.service
Wants=docker.service wg-quick@sm-pair.service
[Socket]
ListenStream={gw}:{listen}
BindToDevice={dev}
FreeBind=yes
[Install]
WantedBy=multi-user.target
""",
        )
        p.unit(
            s,
            key + ".service",
            f"""[Unit]
Description=Private panel transport {name}
Requires={key}.socket
After={key}.socket
[Service]
DynamicUser=yes
PrivateTmp=yes
ProtectSystem=strict
NoNewPrivileges=yes
ExecStart=/usr/lib/systemd/systemd-socket-proxyd --exit-idle-time=120 {target}:{node.PANEL_PORT}
""",
        )
        p.up(s, key + ".socket")
    return gw


def firewall_rules(s):
    here, other = p.addresses(s)
    role = s["role"]
    yield [
        "-d",
        s["ip"],
        "-p",
        "tcp",
        "-m",
        "multiport",
        "--dports",
        ",".join(str(31500 + i) for i in node.ROLES[role]),
    ]
    if role == "exit":
        yield [
            "-i",
            "br-servermaker",
            "-d",
            s["bridge"],
            "-p",
            "tcp",
            "-m",
            "multiport",
            "--dports",
            "31630,31631",
        ]
    yield [
        "-i",
        "sm-pair",
        "-s",
        other,
        "-d",
        here,
        "-p",
        "tcp",
        "--dport",
        "31620" if role == "iran" else "31509",
    ]


def firewall(s, enable):
    for rule in firewall_rules(s):
        p.allow(rule, enable)


def ssh_guard(sm):
    """Keep SSH protection independent of the lifetime of the four inbounds."""
    jail = sm.FAIL2BAN_JAIL
    ports = {int(x) for x in re.findall(r"^port (\d+)$", p.out("/usr/sbin/sshd", "-T"), re.M)}
    connection = os.environ.get("SSH_CONNECTION", "").split()
    if len(connection) == 4 and connection[3].isdigit():
        ports.add(int(connection[3]))
    ports = sorted(ports)
    p.check(ports and all(0 < x < 65536 for x in ports), "Cannot determine SSH ports")
    text = sm.FAIL2BAN_CONFIG + "port = " + ",".join(map(str, ports)) + "\n"
    if jail.exists() or jail.is_symlink():
        p.check(
            jail.is_file() and not jail.is_symlink() and jail.read_text() in (sm.FAIL2BAN_CONFIG, text),
            "Existing SSH jail differs. No overwrite.",
        )
    p.put(jail, text, 0o644)
    p.cmd("fail2ban-client", "-t")
    p.cmd("systemctl", "enable", "--now", "fail2ban")
    node.retry(lambda: pcheck("fail2ban-client", "ping"), 30)
    p.cmd("fail2ban-client", "reload")
    node.retry(lambda: pcheck("fail2ban-client", "status", "sshd"), 15)


def limits(s):
    # Workers get a dedicated file-only jail. No SSH, panel or other service ports.
    ports = ",".join(str(31500 + n) for n in node.ROLES[s["role"]])
    p.check(LOG.parent.is_dir())
    p.check(not LOG.is_symlink() and LOG.is_file())
    for path, body in (
        (
            FILTER,
            r"""[Definition]
datepattern = ^%%Y/%%m/%%d %%H:%%M:%%S
failregex = \[LIMIT_IP\]\s*Email\s*=\s*<F-USER>.+</F-USER>\s*\|\|\s*Disconnecting OLD IP\s*=\s*<ADDR>\s*\|\|\s*Timestamp\s*=\s*\d+
ignoreregex =
""",
        ),
        (
            LIMIT,
            f"""[sermake-v4]
enabled = true
filter = sermake-v4
backend = polling
logpath = {LOG}
port = {ports}
protocol = tcp
banaction = nftables[type=multiport]
maxretry = 1
findtime = 32
bantime = 30m
""",
        ),
    ):
        p.own(s, path, body, 0o644)
    p.cmd("fail2ban-client", "-t")
    p.cmd("fail2ban-client", "reload")
    node.retry(lambda: pcheck("fail2ban-client", "status", "sermake-v4"), 15)


def pcheck(*args):
    node.check(p.cmd(*args, optional=True).returncode == 0, "Local health check failed")


def local_start(s, cfg):
    import pair_route

    p.put(ROOT / "settings", json.dumps(cfg))
    policy(cfg, True)
    for n, _ in gateways(cfg):
        unit = f"sermake-path-{n}"
        extra = f"Environment=XRAY_LOCATION_ASSET={BIN}\nLoadCredential=profile.json:{ROOT}/{n}.json"
        p.unit(
            s,
            unit + ".service",
            pair_route.service(unit, pf.XRAY + " run -c %d/profile.json", extra, p.WG_UNIT),
        )
        p.up(s, unit + ".service")
    p.unit(s, WORKER, worker_unit(s["role"]))
    p.up(s, WORKER)
    call = node.api(cfg)
    node.create_inbounds(cfg, call)
    for n in node.ROLES[s["role"]]:
        node.retry(lambda: cert.check_listener(cfg, n), 45)
    limits(s)
    p.unit(
        s,
        "sermake-v4-refresh.service",
        f"""[Unit]
Description=Reconcile profile certificates and routing policy
After=network-online.target docker.service
[Service]
Type=oneshot
UMask=0077
TimeoutStartSec=750
ExecStart=/usr/bin/python3 -B {p.HOME}/panel_setup.py refresh
ExecStopPost=/usr/bin/python3 -B {p.HOME}/panel_setup.py clean
""",
    )
    p.unit(
        s,
        "sermake-v4-refresh.timer",
        """[Unit]
Description=Check TLS and profile policy hourly
[Timer]
OnCalendar=hourly
RandomizedDelaySec=240
Persistent=true
[Install]
WantedBy=timers.target
""",
    )
    p.up(s, "sermake-v4-refresh.timer")
    return node.descriptor(cfg)


def check_panel(call):
    features = call(node.PREFIX + "server/fail2banStatus")
    p.check(features and features.get("usable") is True, "3x-ui IP limit field is disabled")


def verify_links(call, plans):
    all_links = call(node.PREFIX + "inbounds/allLinks") or []
    links = {}
    for cfg in plans:
        for n in node.ROLES[cfg["role"]]:
            matches = [
                urllib.parse.urlsplit(v)
                for v in all_links
                if v.startswith("vless://") and urllib.parse.urlsplit(v).port == 31500 + n
            ]
            p.check(len(matches) == 1, "Expected one initial link per profile")
            u = matches[0]
            args = dict(urllib.parse.parse_qsl(u.query))
            p.check(
                u.hostname == node.address(cfg, n)
                and args.get("security") == "tls"
                and args.get("sni", u.hostname) == node.sni(cfg, n)
                and args.get("type") in ("tcp", "raw")
                and args.get("allowInsecure", "0") in ("0", "false")
                and str(uuid.UUID(u.username, version=4)) == u.username,
                "Incorrect address, SNI or transport from the panel",
            )
            links[n] = u.username
    p.check(len(set(links.values())) == 4)
    return links


def instagram_check(port):
    """Public page only. Keep redirect cookies in memory and never print response data."""
    try:
        result = p.cmd(
            "curl", "-q", "--noproxy", "", "--proxy", f"socks5h://127.0.0.1:{port}",
            "--proto", "=https", "--proto-redir", "=https", "--location", "--max-redirs", "3",
            "--cookie", "", "--connect-timeout", "10", "--max-time", "25", "--max-filesize", "7500000",
            "-sS", "-w", "%{stderr}\nSM-IG %{http_code} %{url_effective}",
            "https://www.instagram.com/", timeout=30, optional=True,
        )
        status, url = result.stderr.rsplit(b"\nSM-IG ", 1)[-1].decode("ascii").split(" ", 1)
        target = urllib.parse.urlsplit(url)
        if target.scheme != "https" or target.hostname not in ("www.instagram.com", "instagram.com"):
            return "unverified redirect"
        login = target.path.startswith("/accounts/login")
        if status == "429":
            return "HTTP 429 at login" if login else "HTTP 429"
        if result.returncode or not re.fullmatch(r"[1-5]\d\d", status):
            return "incomplete transfer"
        if status != "200":
            return "HTTP " + status
        html = result.stdout.lower()
        if len(html) <= 1024 or b"<html" not in html or b"instagram" not in html:
            return "unverified page"
        return "login page only" if login else "public HTML received"
    except (p.PairError, ValueError):
        return "unverified"


def smoke(cfg, n, ident, cooldown=()):
    import subprocess

    with socket.socket() as test:
        test.bind(("127.0.0.1", 0))
        port = test.getsockname()[1]
    stream = dict(
        network="tcp", security="tls", tlsSettings=dict(serverName=node.sni(cfg, n), allowInsecure=False)
    )
    nxt = dict(address=node.address(cfg, n), port=31500 + n, users=[dict(id=ident, encryption="none")])
    data = dict(
        log=dict(loglevel="none"),
        inbounds=[dict(listen="127.0.0.1", port=port, protocol="socks", settings=dict(udp=True))],
        outbounds=[dict(protocol="vless", settings=dict(vnext=[nxt]), streamSettings=stream)],
    )
    child = subprocess.Popen(
        [pf.XRAY, "run", "-c", "stdin:"],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        child.stdin.write(json.dumps(data).encode())
        child.stdin.close()
        time.sleep(1)
        p.check(child.poll() is None, "Local test client failed")

        def get(url, optional=False):
            return p.cmd(
                "curl",
                "-q",
                "--noproxy",
                "",
                "--proxy",
                f"socks5h://127.0.0.1:{port}",
                "--connect-timeout",
                "10",
                "--max-time",
                "25",
                "--max-filesize",
                "2097152",
                "-fsS",
                url,
                timeout=30,
                optional=optional,
            )

        if n in (6, 8):
            p.check(len(get("https://www.time.ir/").stdout) > 1024, "Iran route unavailable")
        report = quality.diagnose(port, n == 8, cooldown=cooldown)
        quality.display(node.NAMES[n], report)
        p.check(report["verified"] and report["udp"], "Exit or UDP failed for " + node.NAMES[n])
        return report
    finally:
        child.terminate()
        try:
            child.wait(5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()


def activate(s, sock, sm):
    role = s["role"]
    if role == "iran":
        offer = p.recv(sock)
        ident = offer["handoff"]
        selected = offer["direct"]
        p.check(selected in s.pop("direct_choices"), "Exit announced an untested Direct name.")
        p.check(str(uuid.UUID(ident, version=4)) == ident)
        (target,) = [
            r
            for r in json.loads((ROOT.parent / "xray.json").read_bytes())["outbounds"]
            if r["tag"] == "to-de"
        ]
        name = target["streamSettings"]["tlsSettings"]["serverName"]
        cfg = app_config(s, {}, name, ident)
        cert.refresh(cfg, initial=True)
    else:
        ident = node.secret()
        p.send(sock, dict(handoff=ident, direct=s["direct"]["name"]))
        state = sm.read_state()
        cfg = app_config(s, state, s["direct"]["name"], ident)
        gateway = bridge(s, sm)
    s["v4"] = True
    p.save(s)
    p.unit(
        s,
        "sermake-v4-firewall.service",
        f"""[Unit]
Description=SERMAKE four profile firewall
Requires={p.WG_UNIT}
After={p.WG_UNIT} ufw.service docker.service
PartOf={p.WG_UNIT}
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/python3 -B {p.HOME}/panel_setup.py allow
ExecStop=/usr/bin/python3 -B {p.HOME}/panel_setup.py close
[Install]
WantedBy=multi-user.target {p.WG_UNIT}
""",
    )
    p.up(s, "sermake-v4-firewall.service")
    info = local_start(s, cfg)
    reports = {}
    if role == "iran":
        p.send(sock, dict(node=info))
        ids = p.recv(sock)
        p.check(set(ids) == {"6", "8"})
        direct.verify_live(selected, s["peer"])
        for n in (6, 8):
            p.check(str(uuid.UUID(ids[str(n)], version=4)) == ids[str(n)])
            reports[str(n)] = smoke(cfg, n, ids[str(n)])
    else:
        remote = p.recv(sock)["node"]
        call, csrf = sm.xui_session(state)
        plans = [cfg, dict(role="iran", name=state["proxy"], public=s["peer"])]
        try:
            check_panel(call)
            s["nodes"] = {}
            for plan, details in zip(plans, (info, remote)):
                name = plan["role"]
                idx = node.adopt(call, csrf, details, name, gateway)
                s["nodes"][name] = dict(id=idx, pin=details["pin"])
                p.save(s)
                rows = node.retry(lambda: node.assigned(call, name, idx), 80)
                node.advertise(call, csrf, plan, rows)
            ids = verify_links(call, plans)
            p.send(sock, {str(k): ids[k] for k in (6, 8)})
            reports["4"] = smoke(cfg, 4, ids[4])
            limited = {k for k, results in reports["4"]["sites"].items() if results[-1]["status"] == 429}
            reports["2"] = smoke(cfg, 2, ids[2], cooldown=limited)
        finally:
            call("/logout", "POST", {}, csrf)
    scores = {k: quality.summary(v) for k, v in reports.items()}
    p.send(sock, scores)
    peer_scores = p.recv(sock)
    p.check(set(peer_scores) == set("2468") - set(scores))
    scores.update(peer_scores)
    winner = quality.recommend(scores)
    s["route_quality"] = reports
    s["profile_scores"] = scores
    s["recommended"] = node.NAMES[int(winner)] if winner else None
    p.save(s)
    print("  Recommended at installation:", s["recommended"] or "no eligible profile", flush=True)


def unregister(s, sm):
    if s.get("nodes"):
        call, csrf = sm.xui_session(sm.read_state())
        try:
            for role, record in list(s["nodes"].items()):
                node.unregister(call, csrf, role, record["id"], s["bridge"], record["pin"])
                del s["nodes"][role]
                p.save(s)
        finally:
            call("/logout", "POST", {}, csrf)


def remove(s, sm):
    if s.get("direct_probe"):
        p.allow(direct.rule(s), False)
    if s.get("v4"):
        if "sermake-v4-refresh.timer" in s["units"]:
            p.cmd(
                "systemctl",
                "stop",
                "sermake-v4-refresh.timer",
                "sermake-v4-refresh.service",
                timeout=120,
                optional=True,
            )
    if s["role"] == "exit":
        cert.clear_challenge()
    try:
        unregister(s, sm)
        cert.unpublish(sm, s)
    finally:
        # Preserve state for retry if the panel or DNS API is down. Stop public workers first.
        if s.get("v4"):
            if WORKER in s["units"]:
                p.cmd("systemctl", "disable", "--now", WORKER, timeout=75)
            firewall(s, False)
    if WORKER in s["units"]:
        p.cmd("systemctl", "clean", "--what=state", "--what=logs", WORKER, optional=True)


def status(cfg):
    print("  Local 3x-ui node", cfg["role"], flush=True)
    state = json.loads(p.STATE.read_bytes())
    for key, result in state.get("route_quality", {}).items():
        quality.display(node.NAMES[int(key)] + " at installation", result)
    if cfg["role"] == "exit":
        print("  Direct DNS/SNI:", cfg["name"])
        if state.get("direct_ms"):
            direct.ranking(list(state["direct_ms"]), state["direct_ms"])
    rows = node.rows(node.api(cfg))
    for n in node.ROLES[cfg["role"]]:
        (r,) = [r for r in rows if r["tag"] == node.tag(n)]
        if r["enable"]:
            cert.check_listener(cfg, n)
        path = ROOT / ("ip.pem" if n == 2 else "domain.pem")
        expiry = p.out("openssl", "x509", "-noout", "-in", path, "-enddate")
        print(" ", node.NAMES[n], r["port"], "TLS OK" if r["enable"] else "disabled", expiry, flush=True)
    for jail in ("sshd", "sermake-v4"):
        pcheck("fail2ban-client", "status", jail)
    for timer in ("sermake-v4-refresh", "sermake-pair-refresh"):
        for action in ("is-active", "is-enabled"):
            pcheck("systemctl", action, "--quiet", timer + ".timer")
        result = p.out("systemctl", "show", "-p", "Result", "--value", timer + ".service")
        print(" ", timer, result, flush=True)
        p.check(result == "success")
    print("  Use the foreign 3x-ui panel for client settings and QR codes.")


def main(action):
    p.check(os.geteuid() == 0)
    os.umask(0o077)
    if action == "clean":
        cert.clear_challenge()
    elif action in ("allow", "close"):
        firewall(json.loads(p.STATE.read_bytes()), action == "allow")
    elif action == "refresh":
        cfg = json.loads((ROOT / "settings").read_bytes())
        try:
            cert.refresh(cfg)
        finally:
            policy(cfg)
    elif action == "status":
        status(json.loads((ROOT / "settings").read_bytes()))
    else:
        raise p.PairError("Unknown panel action")


if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except Exception as exc:
        print("SERMAKE node maintenance failed", type(exc).__name__, file=sys.stderr)
        sys.exit(1)
