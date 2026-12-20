#!/usr/bin/env python3
"""ServerMaker — fresh Ubuntu host provisioning. Standard library only."""
import argparse
import datetime
import fcntl
import getpass
import http.cookiejar
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

ROOT = Path("/opt/servermaker")
STATE = ROOT / "state.json"
COMPOSE = ROOT / "compose.json"  # JSON is a valid Compose file.
INSTALL = Path("/usr/local/sbin/servermaker")
XUI_IMAGE = "ghcr.io/mhsanaei/3x-ui:3.12.0"
NPM_IMAGE = "jc21/nginx-proxy-manager:2.17.1"
PANEL_PORT, NPM_PORT, INBOUND_PORT = 2053, 81, 10000
CLOUDFLARE = "https://api.cloudflare.com/client/v4"
NPM = "http://127.0.0.1:81/api"
UA = "ServerMaker/1.0"
os.umask(0o077)


class Failure(Exception):
    pass


def note(message):
    print(f"[servermaker] {message}", flush=True)


def require(condition, message):
    if not condition:
        raise Failure(message)


def run(*args, capture=False, timeout=1200, quiet=False):
    """No shell evaluation; never echo arguments (credentials may be present)."""
    try:
        p = subprocess.run(
            list(map(str, args)), check=False, text=True, timeout=timeout,
            stdout=subprocess.PIPE if capture or quiet else None,
            stderr=subprocess.PIPE if capture or quiet else None,
            env={**os.environ, "DEBIAN_FRONTEND": "noninteractive"},
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Failure(f"{args[0]} could not complete ({type(e).__name__})") from None
    if p.returncode:
        raise Failure(f"{args[0]} exited with code {p.returncode}; inspect service logs.")
    return p.stdout if capture else ""


def compose(*args, capture=False, quiet=False):
    return run("docker", "compose", "-p", "servermaker", "-f", COMPOSE, *args,
               capture=capture, quiet=quiet)


def atomic_text(path, data, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=".servermaker-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as f:
            os.fchmod(f.fileno(), mode)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, path)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def save_state(s):
    atomic_text(STATE, json.dumps(s, indent=2) + "\n")


def read_state():
    require(STATE.is_file() and not STATE.is_symlink() and not ROOT.is_symlink(), "State file missing or unsafe.")
    require(STATE.stat().st_uid == 0 and not (STATE.stat().st_mode & 0o077), "State permissions are unsafe.")
    s = json.loads(STATE.read_text())
    require(s.get("schema") == 1, "Unsupported state version.")
    return s


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request(url, method="GET", data=None, token=None, headers=None, opener=None, timeout=30):
    """Fail closed without displaying a response body that may contain credentials."""
    h = {"Accept": "application/json", "User-Agent": UA}
    if token:
        h["Authorization"] = "Bearer " + token
    h.update(headers or {})
    body = None
    if data is not None:
        body = json.dumps(data).encode()
        h["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=h, method=method)
    try:
        # Never use user/global proxy variables for local admin endpoints.
        op = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        with op.open(req, timeout=timeout) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as ex:
        raise Failure(f"{method} {urllib.parse.urlsplit(url).path}: HTTP {ex.code}") from None
    except (OSError, ValueError, urllib.error.URLError) as ex:
        raise Failure(f"{method} {urllib.parse.urlsplit(url).path}: {type(ex).__name__}") from None


def wait_for(label, fn, seconds=180):
    limit = time.monotonic() + seconds
    last = None
    while time.monotonic() < limit:
        try:
            return fn()
        except Failure as e:
            last = e
            time.sleep(3)
    raise Failure(f"{label} not ready: {last}")


def cf(token, path, method="GET", body=None):
    r = request(CLOUDFLARE + path, method, body, token)
    require(r.get("success") is True, "Cloudflare API rejected the request; check scopes/zone.")
    return r["result"]


def fqdn(value):
    value = value.strip().lower().rstrip(".")
    require(len(value) <= 253 and "." in value and
            all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x)
                for x in value.split(".")), "Invalid DNS hostname (use ASCII/punycode).")
    return value


def ask(label, default=None):
    val = input(label + (f" [{default}]" if default else "") + ": ").strip()
    return val or default or ""


def yes(label):
    return ask(label + " (y/N)").lower() in {"y", "yes"}


def new_state():
    zone = fqdn(ask("Cloudflare zone (example.com)"))
    panel = fqdn(ask("3x-ui panel hostname", f"panel.{zone}"))
    proxy = fqdn(ask("Client hostname", f"node.{zone}"))
    require(panel != proxy and panel.endswith("." + zone) and proxy.endswith("." + zone),
            "Use two distinct subdomains within the specified zone.")
    ip = ipaddress.IPv4Address(ask("Public IPv4 of this VPS"))
    require(ip.is_global, "Enter a publicly routable IPv4, not a local/private IP.")
    email = ask("NPM administrator / Let's Encrypt email")
    require(re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email), "Invalid email.")
    proxied = yes("Enable Cloudflare orange-cloud proxy for the client hostname?")
    if proxied:
        require(yes("Confirm zone SSL mode is already Full (strict) and proxy use is permitted"),
                "No zone-wide SSL policy will be changed. Set Full (strict) first.")
    ssh_guard = yes("Install a separate SSH Fail2ban jail if Fail2ban is not already installed?")
    return {
        "ssh_guard": ssh_guard, "schema": 1, "phase": "prepared", "zone": zone, "panel": panel, "proxy": proxy,
        "public_ip": str(ip), "email": email, "proxied": proxied,
        "panel_user": "sm-" + secrets.token_hex(4),
        "panel_password": secrets.token_urlsafe(27),
        "panel_path": "/" + secrets.token_hex(12) + "/",
        "npm_password": secrets.token_urlsafe(27),
        "ws_path": "/" + secrets.token_hex(12),
        "client_uuid": str(uuid.uuid4()), "client_email": "servermaker-client",
        "images": {"xui": XUI_IMAGE, "npm": NPM_IMAGE},
    }


def dns_records(s, token, zone_id, name):
    return cf(token, f"/zones/{zone_id}/dns_records?" +
              urllib.parse.urlencode({"name": name, "per_page": 100}))


def dns_plan(s, token, zone_id):
    """No overwrite or deletion of unrelated records, even on a failed/resumed run."""
    plan = []
    for name, proxied in [(s["panel"], False), (s["proxy"], s["proxied"])]:
        records = dns_records(s, token, zone_id, name)
        require(len(records) < 100, f"Too many DNS records at {name}; inspect manually.")
        want = {"type": "A", "name": name, "content": s["public_ip"],
                "ttl": 1, "proxied": proxied}
        conflicting = [r for r in records if r["type"] in ("A", "AAAA", "CNAME")]
        if not conflicting:
            plan.append(want)
        else:
            require(len(conflicting) == 1 and
                    all(conflicting[0].get(key) == want[key]
                        for key in ("type", "content", "proxied")),
                    f"DNS conflict at {name}; resolve it manually (nothing overwritten).")
    return plan


def cloudflare_preflight(s, token):
    require(bool(token) and "\n" not in token and "\r" not in token,
            "A scoped Cloudflare API token is required.")
    zones = cf(token, "/zones?" + urllib.parse.urlencode({"name": s["zone"], "status": "active"}))
    zones = [z for z in zones if z["name"] == s["zone"]]
    require(len(zones) == 1, "Cloudflare zone not found/active; verify nameservers and permissions.")
    zone_id = zones[0]["id"]
    dns_plan(s, token, zone_id)
    return zone_id


def check_os():
    release = {}
    for line in Path("/etc/os-release").read_text().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            release[k] = v.strip('"')
    require(release.get("ID") == "ubuntu" and release.get("VERSION_ID") in {"22.04", "24.04", "26.04"},
            "Supported Ubuntu LTS versions: 22.04, 24.04, 26.04.")
    require(os.uname().machine in {"x86_64", "aarch64"}, "Use amd64 or arm64.")
    require(shutil.disk_usage("/").free >= 3 * 1024**3, "At least 3 GiB free disk space required.")
    mem = int(re.search(r"MemTotal:\s+(\d+)", Path("/proc/meminfo").read_text()).group(1))
    require(mem >= 900000, "At least 1 GiB RAM required; 2 GiB+ recommended.")
    return release


def check_ports():
    require(shutil.which("ss") is not None, "Install iproute2 first.")
    out = run("ss", "-H", "-ltn", capture=True)
    busy = set()
    for line in out.splitlines():
        fields = line.split()
        if len(fields) >= 4:
            tail = fields[3].rsplit(":", 1)[-1]
            if tail.isdigit():
                busy.add(int(tail))
    conflicts = busy.intersection({80, 443, NPM_PORT, PANEL_PORT})
    require(not conflicts, f"Ports already occupied: {sorted(conflicts)}. No takeover attempted.")
    if shutil.which("docker"):
        # An existing Docker daemon is OK; an existing stack with same project is not.
        names = run("docker", "ps", "-a", "--filter", "label=com.docker.compose.project=servermaker",
                    "--format", "{{.Names}}", capture=True).strip()
        require(not names, "Existing ServerMaker containers found without managed state; inspect manually.")


def install_docker(release):
    # Reuse an existing working Docker Compose; never uninstall or replace other engines.
    if shutil.which("docker"):
        run("docker", "info", capture=True)
        run("docker", "compose", "version", capture=True)
        note("Using installed Docker + Compose.")
        return
    require(not shutil.which("podman") and not Path("/var/lib/docker").exists(),
            "Existing container runtime/data detected. Install Docker manually or use a clean VPS.")
    note("Installing Docker Engine and Compose from the official apt repository.")
    run("apt-get", "update")
    run("apt-get", "install", "-y", "ca-certificates", "curl")
    Path("/etc/apt/keyrings").mkdir(parents=True, exist_ok=True)
    key = Path("/etc/apt/keyrings/docker.asc")
    src = Path("/etc/apt/sources.list.d/docker.sources")
    codename = release.get("UBUNTU_CODENAME") or release.get("VERSION_CODENAME")
    require(codename and re.fullmatch(r"[a-z]+", codename), "Unknown Ubuntu codename.")
    arch = run("dpkg", "--print-architecture", capture=True).strip()
    require(arch in ("amd64", "arm64"), "Unsupported architecture.")
    source_text = f"""Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: {codename}
Components: stable
Architectures: {arch}
Signed-By: {key}
"""
    if src.exists():
        require(src.read_text() == source_text, "Existing Docker apt source differs; inspect manually.")
    else:
        atomic_text(src, source_text, 0o644)
    run("curl", "--fail", "--silent", "--show-error", "--location",
        "https://download.docker.com/linux/ubuntu/gpg", "-o", key)
    key.chmod(0o644)
    run("apt-get", "update")
    run("apt-get", "install", "-y", "docker-ce", "docker-ce-cli", "containerd.io",
        "docker-buildx-plugin", "docker-compose-plugin")
    run("systemctl", "enable", "--now", "docker")
    run("docker", "compose", "version")


def compose_spec(s):
    logs = {"driver": "json-file", "options": {"max-size": "10m", "max-file": "3"}}
    return {"services": {
        "npm": {"image": s["images"]["npm"], "restart": "unless-stopped",
                "ports": ["0.0.0.0:80:80", "0.0.0.0:443:443", "127.0.0.1:81:81"],
                "volumes": ["./npm/data:/data", "./npm/letsencrypt:/etc/letsencrypt"],
                "environment": {"DISABLE_IPV6": "true"}, "logging": logs},
        "xui": {"image": s["images"]["xui"], "restart": "unless-stopped",
                "ports": [f"127.0.0.1:{PANEL_PORT}:{PANEL_PORT}"],
                "volumes": ["./xui/db:/etc/x-ui", "./xui/cert:/root/cert",
                            "./xui/acme:/root/.acme.sh"],
                "environment": {"XUI_ENABLE_FAIL2BAN": "false", "TZ": "UTC",
                                "XUI_PORT": str(PANEL_PORT)},
                "logging": logs},
    }}


def prepare_stack(s):
    expected = json.dumps(compose_spec(s), indent=2) + "\n"
    if COMPOSE.exists():
        require(COMPOSE.read_text() == expected, "Compose file differs from the managed template; refusing overwrite.")
    else:
        atomic_text(COMPOSE, expected)
    for folder in ("npm/data", "npm/letsencrypt", "xui/db", "xui/cert", "xui/acme"):
        (ROOT / folder).mkdir(parents=True, exist_ok=True)
    compose("config", "--quiet")
    compose("pull")
    compose("up", "-d")


def optional_ssh_guard(s):
    if not s.get("ssh_guard"):
        return
    config = Path("/etc/fail2ban/jail.d/servermaker-sshd.local")
    if s.get("ssh_guard_started") or not shutil.which("fail2ban-client"):
        s["ssh_guard_started"] = True
        save_state(s)
        note("Installing Fail2ban for SSH only (no SSH configuration or firewall policy changes).")
        run("apt-get", "update")
        run("apt-get", "install", "-y", "fail2ban", "python3-systemd")
        expected = "[sshd]\nenabled = true\nbackend = systemd\nmaxretry = 6\nfindtime = 10m\nbantime = 30m\n"
        if config.exists():
            require(config.read_text() == expected, "Existing Fail2ban configuration differs.")
        else:
            atomic_text(config, expected, 0o644)
        run("fail2ban-client", "-t", quiet=True)
        run("systemctl", "enable", "--now", "fail2ban")
        run("systemctl", "restart", "fail2ban")
        run("fail2ban-client", "status", "sshd")
    else:
        note("Existing Fail2ban installation detected; preserving it unchanged.")


def install_alias():
    rc = Path("/etc/bash.bashrc")
    old = rc.read_text()
    marker = "# ServerMaker: clear terminal"
    if marker not in old:
        # Preserve an explicitly configured alias (including per-user aliases loaded later).
        with rc.open("a") as f:
            f.write("\n" + marker + "\nif ! alias c >/dev/null 2>&1; then alias c='clear'; fi\n")


def setup_xui(s):
    base = f"http://127.0.0.1:{PANEL_PORT}"
    # Wait until the first user and SQLite migration exist before changing credentials.
    xcmd = ("exec", "-T", "xui", "/app/x-ui", "setting")
    if s["phase"] == "prepared":
        wait_for("3x-ui database", lambda: compose("exec", "-T", "xui", "test",
                 "-s", "/etc/x-ui/x-ui.db", quiet=True))
        # Wait until the local panel server is actually listening.
        def port_open():
            try:
                with socket.create_connection(("127.0.0.1", PANEL_PORT), timeout=2):
                    return True
            except OSError:
                raise Failure("3x-ui port not responding") from None
        wait_for("3x-ui startup", port_open)
        # A previous interrupted run may have changed the same settings; reapply identical values.
        compose(*xcmd, "-port", str(PANEL_PORT), "-username", s["panel_user"],
                "-password", s["panel_password"], "-webBasePath", s["panel_path"],
                "-listenIP", "0.0.0.0", quiet=True)
        compose("restart", "xui")
        s["phase"] = "panel-configured"
        save_state(s)

    # Authenticate with an ephemeral cookie session + native CSRF, never mint a durable API token.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
              NoRedirect(), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    panel_base = base + s["panel_path"].rstrip("/")
    def call(path, method="GET", data=None, csrf=None):
        headers = {"X-Requested-With": "XMLHttpRequest"}
        if csrf:
            headers["X-CSRF-Token"] = csrf
        obj = request(panel_base + path, method, data, headers=headers, opener=opener)
        require(obj.get("success") is True, f"3x-ui rejected {path}.")
        return obj.get("obj")

    csrf = wait_for("3x-ui web", lambda: call("/csrf-token"))
    call("/login", "POST", {"username": s["panel_user"], "password": s["panel_password"]}, csrf)
    csrf = call("/csrf-token")
    prefix = "/panel/api"
    inbounds = call(prefix + "/inbounds/list") or []
    matched = [x for x in inbounds if x.get("port") == INBOUND_PORT or
               x.get("remark") == "servermaker-ws"]
    if not matched:
        client = {"id": s["client_uuid"], "email": s["client_email"], "enable": True,
                  "flow": "", "limitIp": 0, "totalGB": 0, "expiryTime": 0,
                  "subId": secrets.token_hex(8), "reset": 0}
        payload = {
            "up": 0, "down": 0, "total": 0, "remark": "servermaker-ws", "enable": True,
            "expiryTime": 0, "trafficReset": "never", "listen": "0.0.0.0",
            "port": INBOUND_PORT, "protocol": "vless",
            "settings": json.dumps({"clients": [client], "decryption": "none", "fallbacks": []}),
            "streamSettings": json.dumps({"network": "ws", "security": "none",
                                            "wsSettings": {"path": s["ws_path"], "headers": {}}}),
            "sniffing": json.dumps({"enabled": False, "destOverride": []}),
            "shareAddrStrategy": "custom", "shareAddr": s["proxy"],
        }
        note("Creating VLESS/WebSocket inbound with a random client UUID.")
        call(prefix + "/inbounds/add", "POST", payload, csrf)
    inbounds = call(prefix + "/inbounds/list") or []
    matched = [x for x in inbounds if x.get("port") == INBOUND_PORT]
    require(len(matched) == 1, "Managed inbound was not found or duplicated.")
    b = matched[0]
    cfg, transport = json.loads(b["settings"]), json.loads(b["streamSettings"])
    require(b.get("remark") == "servermaker-ws" and b.get("protocol") == "vless" and b.get("enable") and
            transport.get("network") == "ws" and transport.get("wsSettings", {}).get("path") == s["ws_path"] and
            any(c.get("id") == s["client_uuid"] and c.get("enable") for c in cfg.get("clients", [])),
            "Existing inbound differs from managed settings; refusing replacement.")
    # Override advertised address/port/TLS for future panel-generated client links.
    # Xray itself listens on plain WS; NPM terminates TLS.
    expected_host = {"inboundId": b["id"], "remark": "servermaker-public-tls",
                     "address": s["proxy"], "port": 443, "security": "tls",
                     "sni": s["proxy"], "hostHeader": s["proxy"], "path": s["ws_path"],
                     "allowInsecure": False}
    def host_rows():
        return [r for r in (call(prefix + "/hosts/raw") or [])
                if r.get("inboundId") == b["id"] and r.get("remark") == expected_host["remark"]]
    if not host_rows():
        call(prefix + "/hosts/add", "POST", {
            "inboundIds": [b["id"]], "hosts": [s["proxy"]], "port": 443,
            "remark": expected_host["remark"], "security": "tls", "sni": s["proxy"],
            "hostHeader": s["proxy"], "path": s["ws_path"], "allowInsecure": False,
        }, csrf)
    rows = host_rows()
    require(len(rows) == 1 and not rows[0].get("isDisabled") and
            all(rows[0].get(k) == v for k, v in expected_host.items()),
            "3x-ui public host rule not found or differs; refusing overwrite.")
    call(prefix + "/server/restartXrayService", "POST", {}, csrf)
    call("/logout", "POST", {}, csrf)
    s["phase"] = "inbound-configured"
    save_state(s)


def npm_call(path, token=None, method="GET", data=None, timeout=30):
    return request(NPM + path, method, data, token=token, timeout=timeout)


def setup_npm(s, cf_token):
    def health():
        h = npm_call("/")
        require(h.get("status") == "OK", "NPM is starting.")
        return h
    h = wait_for("NPM web/API", health)
    if not h.get("setup"):
        note("Creating the NPM administrator through the first-run API.")
        npm_call("/users", method="POST", data={
            "name": "ServerMaker Admin", "nickname": "Admin", "email": s["email"],
            "roles": ["admin"], "is_disabled": False,
            "auth": {"type": "password", "secret": s["npm_password"]},
        })
    r = npm_call("/tokens", method="POST",
                 data={"identity": s["email"], "secret": s["npm_password"]})
    token = r.get("token")
    require(token, "NPM login failed; check managed credentials.")
    hosts = [s["panel"], s["proxy"]]
    existing = npm_call("/nginx/certificates", token)
    certs = [x for x in existing if set(x.get("domain_names", [])) == set(hosts) and
             x.get("provider") == "letsencrypt"]
    require(len(certs) <= 1, "Multiple matching NPM certificates; inspect manually.")
    if certs:
        cert = certs[0]
    else:
        note("Requesting Let's Encrypt certificate via Cloudflare DNS-01 (up to 15 minutes).")
        cert = npm_call("/nginx/certificates", token, "POST", {
            "provider": "letsencrypt", "domain_names": hosts,
            "meta": {"dns_challenge": True, "dns_provider": "cloudflare",
                     "dns_provider_credentials": "dns_cloudflare_api_token = " + cf_token,
                     "propagation_seconds": 60},
        }, timeout=920)
    cert_id = cert.get("id")
    require(isinstance(cert_id, int) and cert_id > 0, "Certificate request returned no certificate ID.")
    for name, port in [(s["panel"], PANEL_PORT), (s["proxy"], INBOUND_PORT)]:
        expected = {"domain_names": [name], "forward_scheme": "http", "forward_host": "xui",
                    "forward_port": port, "certificate_id": cert_id, "ssl_forced": True,
                    "allow_websocket_upgrade": True, "http2_support": True,
                    "block_exploits": True, "caching_enabled": False, "enabled": True}
        found = [x for x in npm_call("/nginx/proxy-hosts", token) if name in x.get("domain_names", [])]
        require(len(found) <= 1, f"Multiple hosts exist for {name}.")
        if found:
            require(all(found[0].get(k) == v for k, v in expected.items()),
                    f"NPM host conflict for {name}; refusing overwrite.")
        else:
            note(f"Creating HTTPS reverse proxy: {name}")
            npm_call("/nginx/proxy-hosts", token, "POST", expected)
    compose("exec", "-T", "npm", "nginx", "-t", quiet=True)
    s["phase"] = "proxy-configured"
    save_state(s)


def verify_origin(s):
    # Force the connection to the local NPM, preserving real TLS SNI and hostname validation.
    run("curl", "--fail", "--silent", "--show-error", "--max-time", "20",
        "--noproxy", "*", "--resolve", f'{s["panel"]}:443:127.0.0.1',
        f'https://{s["panel"]}{s["panel_path"]}', "-o", "/dev/null", quiet=True)
    # Verify a real TLS WebSocket HTTP upgrade to the inbound, not just a TCP port.
    context = ssl.create_default_context()
    try:
        with socket.create_connection(("127.0.0.1", 443), timeout=10) as raw:
            with context.wrap_socket(raw, server_hostname=s["proxy"]) as sock:
                import base64
                key = base64.b64encode(secrets.token_bytes(16)).decode()
                msg = (f'GET {s["ws_path"]} HTTP/1.1\r\nHost: {s["proxy"]}\r\n'
                       f'Upgrade: websocket\r\nConnection: Upgrade\r\n'
                       f'Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n')
                sock.sendall(msg.encode("ascii"))
                result = b""
                while b"\r\n\r\n" not in result and len(result) < 65536:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    result += chunk
                require(result.startswith(b"HTTP/1.1 101 "), "TLS WebSocket upgrade failed.")
    except OSError as e:
        raise Failure(f"Origin TLS/WebSocket test failed: {type(e).__name__}") from None


def client_uri(s):
    query = urllib.parse.urlencode({"encryption": "none", "security": "tls",
                                    "sni": s["proxy"], "type": "ws", "host": s["proxy"],
                                    "path": s["ws_path"]})
    return f'vless://{s["client_uuid"]}@{s["proxy"]}:443?{query}#ServerMaker'


def write_results(s):
    uri = client_uri(s)
    summary = f"""ServerMaker setup
Panel URL: https://{s["panel"]}{s["panel_path"]}
Panel username: {s["panel_user"]}
Panel password: {s["panel_password"]}
NPM admin (SSH tunnel): http://127.0.0.1:8181/
NPM email: {s["email"]}
NPM password: {s["npm_password"]}
NPM SSH tunnel from your computer: ssh -L 8181:127.0.0.1:81 USER@{s["public_ip"]}
Client hostname: {s["proxy"]}
Client URI: {uri}
"""
    atomic_text(ROOT / "credentials.txt", summary)
    atomic_text(ROOT / "client.txt", uri + "\n")


def status(s):
    compose("ps")
    wait_for("origin HTTPS/WebSocket", lambda: verify_origin(s), seconds=45)
    note("Origin TLS + HTTP panel + WebSocket upgrade verified.")
    note(f"Credentials and client link: {ROOT}/credentials.txt (root-only).")
    note(f"Panel: https://{s['panel']}{s['panel_path']}")
    note("A real client session and off-server DNS reachability must also be tested.")


def backup(s):
    require(s["phase"] == "complete", "Complete provisioning before backing up.")
    dest = ROOT / "backups"
    dest.mkdir(exist_ok=True, mode=0o700)
    path = dest / ("servermaker-" + datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + ".tar.gz")
    require(not path.exists(), "Backup already exists.")
    note("Stopping only ServerMaker containers briefly for a consistent SQLite/certificate backup.")
    compose("stop")
    try:
        with tarfile.open(path, "x:gz") as archive:
            for name in ("state.json", "compose.json", "credentials.txt", "client.txt", "npm", "xui"):
                source = ROOT / name
                if source.exists():
                    archive.add(source, arcname=name)
        path.chmod(0o600)
        # Confirm tar can be opened and required files exist.
        with tarfile.open(path, "r:gz") as archive:
            names = archive.getnames()
            require(all(x in names for x in ("state.json", "compose.json", "credentials.txt")),
                    "Backup archive verification failed.")
    finally:
        compose("start")
    note(f"Backup: {path} (contains private keys/passwords; store securely/off-server).")


def self_test():
    assert fqdn("Panel.Example.COM.") == "panel.example.com"
    try:
        fqdn("bad;host.example.com")
        raise AssertionError("invalid hostname accepted")
    except Failure:
        pass
    s = {"images": {"npm": NPM_IMAGE, "xui": XUI_IMAGE}, "client_uuid": "test",
         "proxy": "node.example.com", "ws_path": "/abc"}
    spec = compose_spec(s)
    assert spec["services"]["npm"]["ports"] == ["0.0.0.0:80:80", "0.0.0.0:443:443", "127.0.0.1:81:81"]
    assert spec["services"]["xui"]["ports"] == ["127.0.0.1:2053:2053"]
    assert "path=%2Fabc" in client_uri(s)
    print("Self-test passed (input validation, compose isolation, URI encoding).")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--check", action="store_true", help="read-only host preflight")
    modes.add_argument("--status", action="store_true", help="show stack status and verify origin")
    modes.add_argument("--backup", action="store_true", help="consistent backup (brief downtime)")
    modes.add_argument("--self-test", action="store_true", help="run offline tests")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return
    require(os.geteuid() == 0, "Run with sudo or as root.")
    release = check_os()
    if args.check:
        if STATE.exists():
            s = read_state()
            note(f"Managed stack exists: {s['phase']}; no mutations made.")
        else:
            require(not ROOT.exists(), f"{ROOT} exists without managed state; inspect manually.")
            check_ports()
            note("Host preflight passed. No changes were made.")
        return

    # Lock for the whole run, including backup. Never allow concurrent installers.
    with open("/run/lock/servermaker.lock", "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Failure("Another ServerMaker process is running.") from None
        if STATE.exists():
            s = read_state()
            if args.backup:
                backup(s)
                return
            if args.status or s["phase"] == "complete":
                require(s["phase"] == "complete", "Provisioning incomplete. Rerun without options.")
                status(s)
                return
            note(f"Resuming existing setup at phase: {s['phase']}.")
        else:
            require(not args.backup and not args.status, "No managed stack yet.")
            require(not ROOT.exists(), f"{ROOT} exists without managed state; inspect manually.")
            check_ports()
            s = new_state()

        if INSTALL.exists():
            require(INSTALL.read_text().startswith("#!/usr/bin/env python3\n\"\"\"ServerMaker"),
                    f"{INSTALL} already belongs to another application.")
        # Token is never put into CLI/history/compose/state; NPM retains it for DNS-01 renewal.
        token = getpass.getpass("Cloudflare token (Zone Read + DNS Edit, this zone only): ")
        zone_id = cloudflare_preflight(s, token)
        if not STATE.exists():
            note(f"Plan: {s['panel']}, {s['proxy']} -> {s['public_ip']}; public ports 80/443.")
            require(yes("Install Docker/Compose if needed, provision these services and create DNS records?"),
                    "Cancelled; no stack or DNS changes made.")
            ROOT.mkdir(mode=0o700)
            save_state(s)
        install_docker(release)
        prepare_stack(s)
        if s["phase"] in ("prepared", "panel-configured"):
            setup_xui(s)
        if s["phase"] in ("inbound-configured", "proxy-configured"):
            setup_npm(s, token)
        wait_for("HTTPS and WebSocket origin", lambda: verify_origin(s), seconds=120)
        # Re-read before creating DNS records. Only create records not already present.
        for record in dns_plan(s, token, zone_id):
            cf(token, f"/zones/{zone_id}/dns_records", "POST", record)
            note(f"Created Cloudflare DNS A record: {record['name']}")
        optional_ssh_guard(s)
        install_alias()
        # A local installed command is useful for future status and backups.
        atomic_text(INSTALL, Path(__file__).read_text(), 0o755)
        write_results(s)
        s["phase"] = "complete"
        save_state(s)
        status(s)
        note("Provisioning finished. Open credentials.txt as root; alias c works in new Bash shells.")
        note("For the existing shell, run: alias c='clear'.")


if __name__ == "__main__":
    try:
        main()
    except (Failure, KeyboardInterrupt, ValueError, OSError) as exc:
        # Avoid dumping JSON bodies, traceback locals, or any secret.
        print(f"[servermaker] STOP: {exc if isinstance(exc, Failure) else type(exc).__name__}", file=sys.stderr)
        if STATE.exists():
            print("[servermaker] Managed state retained; rerun the same installer to resume.", file=sys.stderr)
        sys.exit(1)
